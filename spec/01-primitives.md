# 01 — Cryptographic primitives

## 1.1 Field and encodings

`F` is a 31-bit prime field. It is **KoalaBear**, `p = 2^31 − 2^24 + 1` (Plonky3; chosen over Stwo's M31 by the benchmark of roadmap step 3, D19). The proof system uses an extension field `K ⊇ F` of size ≥ 2^124 for challenges.

| Item | Size | Use |
|---|---|---|
| **digest** | 8 field elements, 32 bytes, ~247 bits | keys (`ak`, `nk`, `ok`), `pd`, `rho`, `rcm`, nullifiers |
| **wide digest** | 10 field elements, 40 bytes, ~309 bits | note commitments `cm`, note-tree nodes, nullifier-tree leaves and nodes (05 §5.3) |
| **proof digest** | 12 field elements, 48 bytes, ~371 bits | Merkle commitments inside STARK proofs (D45); `state_root` and the epoch-circuit digests (header records, `P_E`, `A_E`, running-state digests, coinbase queue; 05 §5.3, 04 §4.5, D68, D70); the hashes of the D57 epoch statement, superseded by D65 and now used only by mock verifiers: `s_i`, statement-tree nodes, `S_E`, `S_E'` (D46, D64) |

The split follows what a collision would break (D35):

| Property | Needs | Classical | Quantum |
|---|---|---|---|
| Binding of `cm`, note tree, nullifier tree, STARK Merkle commitments, `state_root` and epoch-circuit digests (a collision ⇒ inflation or forged proofs) | collision resistance of wide digests | ~2^154 | ~2^124 (Chailloux–Naya-Plasencia–Schrottenloher, small quantum memory); ~2^103 only with ~2^103 qRAM (BHT) |
| Spending authority (`sk` from `ak`/`nk`), forging a `pd` | preimage of digests | ~2^247 (`ak`, `nk`); ≥ 2^186 for multi-permutation inputs such as `pd` (capacity bound of `H`, §1.2) | ~2^123 (Grover) |
| Opening one of ≤ 2^33 tree nodes without a collision | multi-target preimage of wide digests | ~2^276 | ~2^138 |
| Nullifier / `rho` collision (a collision only makes one note unspendable; see 07 §7.7) | collision of digests | ~2^123 | ~2^99 |

Security target: **128 bits classical** for every property that protects funds or supply; quantum costs as in the table.

### Encodings

- **Field element → bytes:** 4 bytes, little-endian, canonical (value < p). Decoders MUST reject non-canonical encodings.
- **Variable-length bytes → field elements:** the byte length as one element (lengths ≥ 2^24 are invalid), then the bytes in 3-byte chunks, each read as a 24-bit little-endian integer (always < p), last chunk zero-padded.
- **Fixed-length bytes → field elements** (used for `txid` in statements): 3-byte chunks without a length element; 32 bytes → **11** elements.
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
| `H2(a, b)` (note tree) | `a, b` wide digests: `H2(a,b) = first10(π(a ‖ b ‖ 0^4) + (a ‖ b ‖ 0^4))` — a compression function with feed-forward, not a sponge |
| `Sponge12(x[])` (the sponge primitive) | Plonky3's `PaddingFreeSponge<π, 24, 12, 12>`: rate 12 (`state[0..12]`), capacity 12 (`state[12..24]`), **overwrite** absorption, no padding. The state starts all zero. `x` is consumed in chunks of 12; element `i` of a chunk **replaces** `state[i]`; after a full chunk `π` is applied. A final partial chunk of `r < 12` elements replaces only `state[0..r]` (`state[r..12]` keep their previous values) and is then permuted. If `x` ends exactly at a chunk boundary no further permutation is applied; for empty `x` no permutation is applied at all. Output: `state[0..12]`. Not injective on its own (from the zero state `Sponge12(x) = Sponge12(x ‖ 0^k)` whenever both fit in one chunk, and `Sponge12([]) = 0^12`); the protocol uses it only through `H`. It is also the leaf hash of the Merkle commitments inside proofs (04 §4.1, D45), which hash rows of a width fixed by the verifier key. |
| `H(ds, x[])` (every other protocol hash; D64) | `H(ds, x) = first_w(Sponge12([ds, len(x)] ‖ x))`: the domain constant `ds` and the number of elements `len(x)` are the first two absorbed elements, then `x`. `w` is the output width of `ds` (table below): 8 (digest), 10 (wide digest) or 12 (proof digest). The encoded input has at least two elements, so at least one permutation is applied. `len(x)` MUST be `< 2^24`. |

`H` absorbs `2 + len(x)` elements and takes `⌈(2 + len(x)) / 12⌉` permutations. Every use (02–04):

| Use | `ds` | `len(x)` | Permutations | Output |
|---|---|---|---|---|
| `ak = H(DS_AK, sk)`, `nk = H(DS_NK, sk)` | 1, 2 | 8 | 1 | digest |
| `ok = H(DS_OK, [owner_type] ‖ ak ‖ nk)` | 3 | 17 | 2 | digest |
| `pd = H(DS_PD, ok ‖ d)` | 4 | 12 | 2 | digest |
| `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` | 5 | 28 | 3 | wide |
| `nf = H(DS_NF, nk ‖ rho)` | 6 | 16 | 2 | digest |
| `rho = H(DS_RHO, nf_0 ‖ [j])` | 7 | 9 | 1 | digest |
| coinbase `rho`, `rcm` (`limbs(h) ‖ [k]`) | 8, 9 | 5 | 1 | digest |
| `s_i = H(DS_STMT, statement)` (04 §4.5) | 16 | 62 (2→2) / 110 (8→2) | 6 / 10 | proof digest |
| statement-tree node `H(DS_STMTNODE, left ‖ right)` | 18 | 24 | 3 | proof digest |
| `S_E' = H(DS_STMTROOT, S_E ‖ [m])` | 17 | 13 | 2 | proof digest |
| state root `R_h = H(DS_STATE, limbs16_u64(h) ‖ σ_h)` (05 §5.3; 40-element `σ`, D132) | 19 | 44 | 4 | proof digest |
| nullifier-tree leaf `H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])` (05 §5.3; `H2`, not `H`) | 20 | — | 1 | wide |
| queue head `H(DS_CBQ, limbs16_u64(j) ‖ [n])` (05 §5.3) | 21 | 5 | 1 | proof digest |
| header record `rec_h = H(DS_PREC, …)` (04 §4.5.1) | 22 | 72 | 7 | proof digest |
| header accumulator `A_E = H(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16_u64(E))` | 23 | 28 | 3 | proof digest |
| positional payee digest `Y` (04 §4.5.7): task `H(DS_PAYEE, pd)`, padded upper or chain `H(DS_PAYEE, pd ‖ Y_child)`, unpadded upper `H(DS_PAYEE, pd ‖ Y_L ‖ Y_R)` | 24 | 8 / 20 / 32 | 1 / 2 / 3 | proof digest |
| queue step `H(DS_CBQSTEP, q ‖ cm_k)` (05 §5.3) | 26 | 22 | 2 | proof digest |
| queue-tree node `H(DS_CBQNODE, left ‖ right)` | 27 | 24 | 3 | proof digest |
| record-tree node `H(DS_PRECNODE, left ‖ right)` (04 §4.5.1) | 28 | 24 | 3 | proof digest |
| running-state digest `D(ρ) = H(DS_RUNSTATE, …)` (04 §4.5.3, in-circuit) | 29 | 97 | 9 | proof digest |
| root-commitment list `H(DS_ROOTKEYS, commit(I_2) ‖ … ‖ commit(I_24))` (04 §4.5.4, in-circuit) | 31 | 276 | 24 | proof digest |

`ds` is a domain-separation constant:

| Constant | Value | Purpose | Output |
|---|---|---|---|
| `DS_AK` | 1 | `ak = H(DS_AK, sk)` | digest |
| `DS_NK` | 2 | `nk = H(DS_NK, sk)` | digest |
| `DS_OK` | 3 | owner key | digest |
| `DS_PD` | 4 | payment destination | digest |
| `DS_CM` | 5 | note commitment | **wide** |
| `DS_NF` | 6 | nullifier | digest |
| `DS_RHO` | 7 | output rho | digest |
| `DS_CBRHO` | 8 | coinbase rho | digest |
| `DS_CBRCM` | 9 | coinbase rcm | digest |
| `DS_STMT` | 16 | transaction statement hash `s_i` of the D57 epoch statement; superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STMTROOT` | 17 | epoch statement root `S_E'` (D57); superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STMTNODE` | 18 | statement-tree node (D57, D64); superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STATE` | 19 | state root `R_h` (05 §5.3; D65) | **proof digest** |
| `DS_NFLEAF` | 20 | nullifier-tree leaf tag inside `H2` (05 §5.3; D69; an element of the `H2` input, not an `H` domain) | — |
| `DS_CBQ` | 21 | coinbase-maturity queue digest `q_j` (05 §5.3; D68) | **proof digest** |
| `DS_PREC` | 22 | header record `rec_h` (04 §4.5; D70) | **proof digest** |
| `DS_HIST` | 23 | header accumulator `A_E` (04 §4.5; D70) | **proof digest** |
| `DS_PAYEE` | 24 | positional payee digest `Y` of a payee position or of the chain statement (04 §4.5.7; D76, D83; inputs of 8, 20 or 32 elements) | **proof digest** |
| `DS_PAYEE_CH` | 25 | retired, reserved (was the challenge hash of the D77 payee-list merge, superseded by D83); MUST NOT be reused | — |
| `DS_CBQSTEP` | 26 | coinbase-queue chaining step `q ← S12(DS_CBQSTEP, q ‖ cm_k)` (05 §5.3; D68, D64) | **proof digest** |
| `DS_CBQNODE` | 27 | node of the coinbase-queue tree `cbq_root` (05 §5.3; D68, D64) | **proof digest** |
| `DS_PRECNODE` | 28 | node of the header-record tree `P_E` (04 §4.5; D70, D64) | **proof digest** |
| `DS_RUNSTATE` | 29 | running-state digest `D(ρ)` of the transition relations (04 §4.5.3; D82) | **proof digest** |
| `DS_REGLEAF` | 30 | retired, reserved (was the leaf of the registry tree, D105, removed with the registry by D132); MUST NOT be reused | — |
| `DS_ROOTKEYS` | 31 | in-circuit pin of the list of the 23 root commitments `commit(I_2) … commit(I_24)` in `B` and `C` (04 §4.5.4; D89; 276 elements) | **proof digest** |
| — | 32–39 | reserved | |
| `DS_SIGMSG` | 40 | authorization signature: message digest `μ` (D152; single-permutation hash below, not `H`) | 6 elements |
| `DS_WCHAIN` | 41 | authorization signature: Winternitz chain step `F` (D152; not `H`) | digest |
| `DS_WLEAF` | 42 | authorization signature: initial value of the one-time-key compression (D152; not `H`) | digest |
| `DS_XNODE` | 43 | authorization signature: XMSS tree node `N` (D152; not `H`) | digest |
| `DS_AUTH` | 44 | authorization signature: auth root `A` (D152; not `H`) | digest |
| `DS_WSK` | 45 | authorization signer: secret chain starts and randomizers (D152; signer-side only, not `H`) | digest |
| — | 46–63 | reserved | |

`S12(ds, x)` in 04 §4.5 and 05 §5.3 (D65) denotes `H(ds, x)` with a 12-element output. The epoch statement of D57 (superseded by D65, which is implemented; its hashes are used only by mock verifiers) is `s_i = H(DS_STMT, statement)`, statement-tree nodes `H(DS_STMTNODE, left ‖ right)`, `S_E` their root over `s_1 … s_m` padded with `0^12` to a power of two (`Z_0 = 0^12`, `Z_{k+1} = node(Z_k, Z_k)`; `m = 0`: `0^12`, `m = 1`: `s_1`) and `S_E' = H(DS_STMTROOT, S_E ‖ [m])`, with the 44-element public statement `S_E ‖ limbs16(E) ‖ S_E' ‖ limbs16(pd_agg)` (the `kd-epoch` relations before D65). D64 requires domain and length binding for every protocol use; every D65 hash (state root, queue, record and accumulator trees, payee lists, running state) is an `H` with its own constant (table above, D82).

Rules for `H`: `ds = 0` and the values 10–15 are reserved and never used; each `ds` is used with exactly one output width (the table above), because a shorter output is a prefix of a longer one. A new use MUST take a new `ds`. The permutation's round structure (4 full + 23 partial + 4 full rounds, 24 constants per round, the Cauchy matrix `M` in every round, no initial linear layer) is the one above and is repeated in the `structure` field of the constants file `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json`.

**Security of `H`** (π modelled as an ideal permutation). The encoding `e(ds, x) = [ds, len(x)] ‖ x` is injective, and `ds` and `len(x)` are in the first chunk, so two different inputs either differ in the first chunk or have the same length, hence the same number of permutations and the same size `r` of the final chunk. Let `H(ds, x) = H(ds', x')` with `(ds, x) ≠ (ds', x')`, and compare the inputs of the last permutations. If they differ, the first `w` output elements of two different π inputs are equal (an output collision, ~`p^{w/2}` work: 2^124 for digests, 2^155 for wide digests, 2^186 for proof digests). If they are equal, so are their 12-element capacities; going back one permutation at a time, either two different π inputs give equal 12-element capacities (~`p^6` ≈ 2^186), or one chain reaches its zero initial capacity while the other has a π output with zero capacity (a capacity preimage, ~`p^12` ≈ 2^372), or every permutation input is equal, which (equal first chunks ⇒ equal `len`, equal `r`) means `e(ds, x) = e(ds', x')`. Hence generic collision resistance is `min(p^{w/2}, p^6)`, i.e. the output width (2^124 / 2^155 / 2^186 for 8 / 10 / 12 elements; the capacity, ≈ 372 bits, allows ≈ 186), and preimage resistance is `min(p^w, p^6)` ≥ 2^186 for every width (2^247 for the one-permutation `ak`, `nk`). The partial final chunk keeps `state[r..12]` instead of zero padding; this is harmless because `r` is fixed by `len(x)` in the first chunk. Domain separation: every use has its own `ds`, including the statement hash, the statement-tree nodes and `S_E'` (so none of them can equal another except by a collision); a domain constant in the rate and an IV in the capacity are both standard ways to separate domains (the rate form was chosen because the epoch circuit's permutation table pins the initial capacity of a sponge to zero, D64). `H2` is a separate construction: note-tree nodes are never compared with `H` outputs except at the leaves, where the leaf is the `cm` computed in the circuit and the depth is fixed (32). The Merkle leaves and the Fiat–Shamir challenger inside proofs (04 §4.1) are proof-system internals; their digests are never compared with protocol digests.

**Authorization signature** (owner type 1, D152). The signature verified by the transaction circuit's signature slot (04 §4.2) uses single permutations of `π` in **compression mode** with 8-element (248-bit) outputs, not `H`. `F`, `N`, `A` and `μ` put their own domain constant (table above) in `state[0]` and fixed zeros in their unused positions, so they are separated from each other; the leaf compression starts from `acc_0 = [DS_WLEAF, 0^7]` and chains with a feed-forward, so its later inputs `acc_t ‖ e_{2t} ‖ e_{2t+1}` carry no constant, and its output is only compared with leaf values. They are separated from the first permutation of every `H`, whose `state[0]` is another `ds` and whose capacity is zero. A later chunk of a multi-chunk `H` and an `H2` input carry data in `state[0]`; such a call can share a permutation input with a slot hash only where permutation outputs (an `H` capacity, an `H2` sibling) take the slot input's constants and zeros, and it never yields a value the slot compares: every comparison (a chain end, a tree node, the auth root, the digest bits of the signed message) still needs a preimage or a second preimage of that specific output (the bounds under *Security* below). The hashes:

```text
chain step   F(k, x)          = first8(π([DS_WCHAIN, k, x, 0^14]))                    k < 152 the chain index
leaf         acc_0 = [DS_WLEAF, 0^7],  acc_{t+1} = first8(π(acc_t ‖ e_{2t} ‖ e_{2t+1})) + acc_t,  leaf = acc_76
tree node    N(l, a, b)       = first8(π([DS_XNODE, l, a, b, 0^6]))                   l < 20 the level
auth root    A(root, h)       = first8(π([DS_AUTH, h, root, 0^14]))                   h ≤ 20 the tree height
digest       μ(q, ρ, txid)    = first6(π([DS_SIGMSG, q, ρ, pack_fixed(txid), 0^7]))   ρ: 4 elements, q the leaf index
signer only  s_k(q)           = first8(π([DS_WSK, q, k, ss, 0^13]))                   secret chain start of leaf q
             ρ(q, n)          = first4(π([DS_WSK, q, 2^24 + n, ss, pack_fixed(txid), 0^2]))   randomizer, attempt n
```

The scheme is XMSS over a Winternitz one-time signature with `w = 2` (a published construction; the instantiation on `π` is ours and is listed for independent review, 08 §8.6 Q18):

- **Encoding.** `μ_e = q_e · 2^24 + r_e` with `0 ≤ r_e < 2^24`, `e = 0..5`. If some `q_e = 127` the digest is not encodable and the signer takes the next attempt `n` (probability `6 · 2^-31`); otherwise `q_e ≤ 126`. The 144 message bits `β_0 … β_143` are the bits of `r_0, …, r_5`, least significant first; the checksum `c` = the number of zero message bits (`c ≤ 144`) gives `β_144 … β_151` (bits of `c`, least significant first).
- **One-time key and signature.** Leaf `q` has 152 secret chain starts `s_k(q)` and chain ends `e_k = F(k, s_k)`; its leaf value is the compression `leaf(e_0 … e_151)` above. The signature on digest bits `β` reveals `σ_k = s_k` where `β_k = 0` and `σ_k = e_k` where `β_k = 1`; the verifier recomputes `e_k = F(k, σ_k)` for `β_k = 0` and takes `e_k = σ_k` otherwise.
- **Tree.** An XMSS tree of height `h` over the `2^h` leaves: a node of level `l + 1` is `N(l, left, right)` of its two children at level `l` (leaves are level 0, so the root is made with `l = h − 1`); the root and `h` give `A(root, h)`. `+` in the leaf compression is element-wise addition in `F`. A signature is `(q, h, ρ, σ_0 … σ_151, path_0 … path_{h−1})` with `q < 2^h` (`path_l` the sibling at level `l`); the verifier starts from the leaf and, for `l = 0 … h − 1`, takes bit `l` of `q` (least significant first): `cur = N(l, cur, path_l)` if it is 0, `N(l, path_l, cur)` if it is 1. A decoder rejects `h > 20`, `q ≥ 2^h`, a wrong length and any element `≥ p`.
- **Security.** A forgery from one signature needs a digest whose bits dominate the signed bits position by position (the checksum then forces equality): a second preimage on the 144-bit randomized digest, ~2^144 classical and ~2^72 with Grover (NIST category 1 or better); `q` in the digest separates the leaves of a key. Chain values have 248 bits, which leaves > 2^200 against multi-target inversion over all keys and leaves. Signing two different messages with one leaf breaks this bound (07 §7.13).

Conventions: indices absorbed as `[j]`, `[k]`, `[m]` are single field elements (`< p`); `len(x)` is one field element; the statement Merkle root `S_E` (04 §4.5) over `m = 0` statements is the zero 12-element proof digest (one zero leaf), for `m = 1` it is `s_1`.

Poseidon is used **only** where a circuit needs it. Chain-level hashes use SHA3-256 (§1.3).

## 1.3 SHAKE256 / SHA3-256 (outside circuits)

Used for key derivation, channel secrets, tags, masks, seed checksums, and all chain-level hashes: `txid`, `wtxid`, `block_id`, epoch proof ids and the Merkle roots of block data (05 §5.2).

```
KDF(label, inputs..., outlen) = SHAKE256( "krado/v1/" || label || 0x00 || enc(inputs) )[0..outlen]
```

`enc` prefixes every input with its length as 4-byte little-endian `u32`. `label` is ASCII. Integer inputs (account `a`, indices `i`, `j`, counter `n`, output index) are encoded as 4-byte little-endian `u32`; byte strings (secrets, nullifiers, digests) as their canonical bytes.

Labelled hashes: `SHA3-256("krado/v1/<label>" ‖ data)`. The complete list of labels (it MUST stay prefix-free, §1.6):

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
| `kdf` | full address (02 §2.4) | 1 248 B | 1 256 B, jumbled | 2 020 |
| `kdd` | deposit address (02 §2.5) | 64 B | 72 B, jumbled | 126 |
| `kdv` | incoming viewing key | 64 B | 72 B, jumbled | 126 |
| `kdx` | full viewing key (02 §2.3; D172: `[t] ‖ view ‖ out ‖ X ‖ nk`) | 129 B | 137 B, jumbled | 230 |
| `kdm` | mining key (02 §2.7; D167) | 64 B | 72 B, jumbled | 126 |

Testnet HRPs append `t` (e.g. `kdft`; one character more). The HRPs `kds` / `kdst` (the former short address) are retired and reserved; decoders reject them like any unknown HRP (D132). Character count = `len(hrp) + 1 + ⌈8 · len(encoded payload) / 5⌉ + 6`.

Not an address: the HRP `kdn` is the **short** encoding of a node's RPC key fingerprint (06 §6.11, D160): plain bech32m of its 32 bytes (62 characters), without payload checksum, F4Jumble or testnet suffix. The rules of this section apply to the long encodings above only.

Details:
- **Payload checksum** (D103, D108). For a long encoding with HRP `hrp` (as written, testnet suffix included) and payload `x`:
  ```
  chk     = SHA3-256("krado/v1/addr-checksum" ‖ u8(len(hrp)) ‖ hrp ‖ x)[0..8]
  encoded = bech32m(hrp, F4Jumble(x ‖ chk))
  ```
  The checksum binds the object type and network as well as the payload. bech32m guarantees error detection only up to 90 characters; for the long strings its 30-bit checksum still catches random errors with probability `1 − 2^-30`, and `chk` adds 64 bits (an undetected error, e.g. from a transcription or a faulty QR decoder, has probability ≈ 2^-94), which matters because a corrupted full address with a valid-looking key would silently burn the payment. Because `chk` is appended **before** F4Jumble, it is spread over the whole string like the rest of the payload. The checksum exists only in the string encoding: every other use of a payload (e.g. the full address hashed into first-contact randomness, 03 §3.3) takes the payload `x` without it.
- F4Jumble is the ZIP 316 algorithm applied to the bytes `x ‖ chk` only; unlike Zcash unified addresses **no HRP padding** is appended (the bech32m checksum and `chk` already cover the HRP).
- Payloads: full address 1248 B, deposit address 64 B, IVK 64 B (`view_a ‖ ok_a`), FVK 129 B (`[t] ‖ view_a ‖ out_a ‖ X_a ‖ nk_a`, `X_a = ak_a` for `t = 0` and `A_a` for `t = 1`; `ok_a` is recomputed; D172), mining key 64 B (`ok_a ‖ mine_a`, 02 §2.7).
- Decoding of a long encoding: bech32m checksum and HRP, exact encoded length (payload + 8), F4Jumble⁻¹, then recompute `chk` and compare it with the last 8 bytes; a mismatch makes the string invalid (decoders MUST verify it). Address decoders MUST check, in addition to HRP, both checksums and exact length: every embedded digest is canonical (`pd`, `ok`, `X`, `nk`; the `ok_a` of a mining key), the owner-type byte of a full viewing key is 0 or 1 (2 is reserved for m-of-n and rejected until it is specified, D172), and the X-Wing public key of a full address passes the FIPS 203 encapsulation-key check. Address decoders (wallet level) additionally reject a full address whose X25519 half is a small-order point, i.e. for which X25519 with any clamped scalar gives the all-zero output (such an address cannot be paid with an implementation that rejects all-zero X25519 secrets) (D52).
- All labels of labelled SHA3 hashes (§1.3) are prefix-free (no label is a prefix of another; `epoch-key` violated this and was renamed `vkey`, D108); new labels MUST keep this property and be added to the table of §1.3.
- `varint` decoding reads one value from a stream; every enclosing structure MUST consume exactly its own bytes (trailing bytes make the structure invalid).
