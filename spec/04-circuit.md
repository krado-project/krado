# 04 — Circuits

## 4.1 Proof system requirements

Applies to every circuit (transaction and epoch) unless stated otherwise.

| Requirement | Value |
|---|---|
| Type | Hash-based STARK (FRI or WHIR/STIR), transparent, no trusted setup |
| Framework | Plonky3 (decided by benchmark against Stwo, D19) |
| Soundness regime | **Proven bounds only** (D6): proximity parameters within the Johnson bound, no reliance on up-to-capacity proximity-gap or list-decoding conjectures (several were disproved in 2025–2026). |
| Soundness level | ≥ 128 bits classical, grinding included. The quantum (QROM) soundness bound of the Fiat–Shamir-transformed proof, computed per Chiesa–Manohar–Spooner, MUST be documented alongside; for the transaction proof it MUST be ≥ 128 bits work-normalised, `min(−log2 ε_rbr / 2, κ/3)` (`refimpl/soundness/fri_soundness.py` `quantum_bits`; D350). |
| Commitments inside the proof | Transaction proofs (D350): Merkle trees over 13-element digests (`κ = 402.9` bits, `κ/3 = 134.3`); a leaf is hashed by the overwrite-mode sponge on `π` with rate 11 and capacity 13, which outputs 11 elements and, after one more `π`, 2 more (two squeezed blocks; Bertoni–Daemen–Peeters–Van Assche, Eurocrypt 2008), a node by the same sponge over the 26 elements of its two children; 9-element hiding salts; rate-11 duplex challenger (capacity 13). Epoch proofs: the same Q128 geometry without salts, Merkle trees of 13-element digests (D361, D370; 12-element proof digests and a rate-12 duplex challenger before, D45), rate-11 duplex challenger (4.5) |
| Proof layout (transaction, D44, D49, D153, D390) | Hiding uni-STARK with **two** Merkle commitments: the trace (79 + 16 random columns, D350, D343, D390) and the quotient commitment, whose leaves hold the 8 quotient chunks (16 + 16 columns each) followed, as the 9th matrix, by the zero-knowledge randomization polynomial `R` (16 + 16 columns), all of committed height `2N · 16` (rate 1/16, D384). `R` is committed in the round of the quotient (after `α`, before `ζ` and every FRI challenge) and opened at `ζ`; the 478 FRI-batched functions (D391; 258 with V1's quintic field) and every soundness term are those of the upstream layout with a separate `R` commitment (argument `docs/benchmarks/single-commitment.md`, independent review `docs/reviews/plonky3-single-commitment.md`; vendored Plonky3 patch, `vendor/README.md`). The layout is fixed by the verifier's configuration: a proof that carries a separate randomization commitment is invalid. |
| Fiat–Shamir | The transcript MUST absorb **all** public inputs of the circuit (transaction: the whole statement incl. `txid`; epoch: the 58-element statement of every node proof of 4.5, D376 — the chain statement `limbs16_u64(E) ‖ R ‖ A ‖ vk ‖ Y ‖ [n] ‖ [d]` or the transition statement `D_in ‖ D_out ‖ P ‖ limbs16_u64(E) ‖ Y ‖ [c] ‖ [d]`, `Y` the positional payee digest of 4.5.7) before the first challenge, after a seed that fixes the number of public values. The commitment hash MUST NOT need programming by the zero-knowledge simulator (salted leaves, 9-element salts, D350). These two conditions reduce non-malleability to adaptive knowledge soundness and zero knowledge (assumption A-Q3, 08 §8.5, D141). |
| Zero knowledge | Transaction circuit: MUST use the ZK variant (randomised trace, salted Merkle leaves). Epoch circuits: not zero-knowledge (their witness is public). Making the chain proofs hiding, as planned by D141, was measured at ≈ 5× the proving time of every hiding node and over the memory and soundness budgets (`docs/design/q3-simulation-extractability.md` §10) and replaced by D145: the chain step has no payee position of its own, so the outer proof's statement has no payee input that `t.Y` does not already bind (4.5.4, 4.5.7). |
| Hash inside the proof system | the Poseidon (Poseidon1) permutation `π` of 01 §1.2, the authors' reference instance (D191; Poseidon2 before D191); in transaction proofs in the rate-11 / capacity-13 geometry of D350, whose two-block squeeze (`kd_circuit::q128::RateSqueezeSponge`) is the project's own construction and needs an external review before mainnet (D350; `docs/design/pq128.md` §5.3) |
| Proof size (transaction) | **Q128 (D350)**: over 1 000 proofs per shape on the transaction AIR of D390/D391 (`docs/benchmarks/q128.md` §9) min / mean / max 473 742 / 482 037 / 487 730 bytes (2→2) and 575 190 / 583 258 / 590 530 bytes (8→2) (D392; with the signature slot, D385: max 596 782 / 651 635; 285 queries, D374: max 1 069 598 / 1 176 006), so the goal ≤ 320 KB of D198 is not met (an owner decision, `docs/design/pq128-consensus.md` §4); `WITNESS_MAX` (05 §5.1) follows from the largest proof by the D48 procedure (D351). V1 (before D350), measured under proven parameters (D44, D49, D153) with 12-element proof digests (D45), the two-commitment layout above and the signature slot: mean 275 437 / max 281 111 bytes (2→2) and 304 513 / 310 071 bytes (8→2) over 1 000 proofs each, re-measured with the Poseidon1 `π` (D191, `docs/benchmarks/circuit-params.md` §4; D154's sample, from which `WITNESS_MAX` was derived: 275 554 / 282 839 and 304 594 / 309 927) (before the slot: 224 104 / 229 111 and 270 996 / 276 423) (with a separate randomizer commitment: ~251 / ~309 KiB); the M2 prototype had ~410–490 KiB. **Goal ≤ 320 KB** (320 000 bytes) per proof, both shapes (D198): met by the mean and the maximum of both shapes. The original goal ≤ 120 KB / acceptable ≤ 250 KB is superseded by D198 (≤ 120 KB is not reachable without weaker bounds). A goal, not a consensus limit: the consensus maximum is `WITNESS_MAX(shape)` (05 §5.1, D48, D154) |
| Parameters (Q128, D350, D384, D391; D49, D153, D343, D390) | trace heights 1 024 (2→2) / 4 096 (8→2) without a signature slot (D390; the hiding budget `N ≥ 2·(queries + 16·2) = 330` is below both); **Johnson (list-decoding) regime with multiplicity m = 3 (D384)**, rate 1/16 (`log_blowup` 4), **133** FRI queries, 20 bits of query grinding, folds of arity ≤ 8 to final polynomials of 2^9 (2→2, one fold of arity 4) / 2^10 (8→2, one fold of arity 8) coefficients (D391; the smallest mean proofs at this rate over 20 proofs per candidate: 2→2 2^8 / 2^10 are 2.1 / 4.6 % larger, 8→2 2^8 / 2^9 / 2^11 are 1.3 / 2.6 / 6.3 % larger; `docs/benchmarks/q128.md` §9), challenge field `K = F[X]/(X^16 − 3)` (`|K| ≈ 2^495.8`, vendored Plonky3 patch 0010; FRI batching above degree 8: patch 0011), 16 random codewords, 8 quotient chunks; project calculator on the exact shapes (79 + 16 columns, 885 / 939 constraints since D390, 478 batched polynomials; `crates/kd-circuit/scripts/soundness.sh`): proven classical λ = 199.93 bits for both shapes (bounded by the hash term `(κ − 3)/2`; `λ_rbr` 255.42), **QROM work-normalised 128.21 (2→2) / 128.21 (8→2)**, `κ/3` = 134.28; 132 queries give 127.32, so 133 is the minimum at m = 3 (the round-by-round terms and their theorems: table below). D350–D383 shipped rate 1/8, 285 queries and final polynomials 2^10 / 2^11 in the unique-decoding regime (128.3 QROM bits, 284 queries 127.9); D44 had rejected the Johnson regime for the quintic field only (`docs/design/pq128-jbr.md`). V1 (before D350; the baseline `kd_circuit::v1`): 132 queries, quintic challenge field, 5 random codewords, 128.55 / 128.56 proven classical bits, 64.8 / 64.8 QROM on the same AIR (`soundness.sh v1`); each permutation of `π` occupies 5 trace rows of a 24-cell state block `S` and a 24-cell auxiliary block `A` (row 0: the input and full round 0; rows 1–2: full rounds 1–3 and the 23 partial-round S-box outputs, from which the affine partial-round state is recomputed; rows 3–4: full rounds 4–7, the output in `A` of row 4; D49, D191; `crates/kd-circuit/src/poseidon.rs`); layout and calculator output in `docs/benchmarks/circuit-params.md` and `docs/design/hw-wallets-multisig.md` §12 |
| Proving (2→2) | goal < 2 s and < 1 GB RAM on a current mid-range phone; Q128 not measured on a phone (a 32-vCPU x86-64 box with AVX-512, shared, default target: one thread 6.7 s (2→2) / 29 s (8→2), 12 threads 0.98 / 4.3 s median, peak RSS 112 / 392 MB; D392, `docs/benchmarks/q128.md` §9) |
| Verification | **goal < 60 ms on one core** (D198): met by Q128 on one thread of a quiet 32-vCPU x86-64 box with AVX-512: median 39 / 49 ms (2→2 / 8→2; `docs/benchmarks/q128.md` §10); 71 / 88 ms on the same kind of box under load (D392, §9); V1 met it, median 46–47 ms (2→2) and 52 ms (8→2) single-threaded on the build server (Intel Xeon E5-2695 v4, 2.1 GHz) since D191 (`docs/benchmarks/circuit-params.md` §4). The original goal < 15 ms on one desktop core is superseded by D198. A goal, not a consensus limit |

**Soundness of the transaction proofs (D384).** Round-by-round errors of the Plonky3 protocol above (DEEP-ALI with constraints batched by powers of one challenge, hiding PCS with 16 random codewords, all `N_b = 478` opened columns reduced by powers of one challenge at one height, FRI folds, final polynomial read in clear, query grinding), Johnson regime with `m = 3`: agreement `α = √ρ(1 + 1/2m)` (ρ = 1/16), list size `ℓ = 1/(2η√ρ₊)` = 48.1 / 48.0 (`η = α − √ρ₊`, `ρ₊ = (N + 2)/|D|`), `|K| = p^16`; bits are `−log2` of the error after grinding for 2→2 / 8→2 (`crates/kd-circuit/scripts/soundness.sh`; derivation and hypotheses in `docs/design/pq128-jbr.md` §2):

| round | error | source | bits |
|---|---|---|---|
| ALI (constraint combination, powers) | `ℓ(C − 1)/|K|` | ethSTARK (ePrint 2021/582) Thm 5 item 1, Remark 6 | 480.44 / 480.36 |
| DEEP (out-of-domain point) | `ℓ²(a·N + N + a)/(|K| − a|D| − N)` | ethSTARK Thm 5 item 2 | 470.47 / 468.48 |
| FRI batching (powers, curve of degree `N_b − 1`) | `(N_b − 1)·max((m+½)^7|D|²/(2ρ^{3/2}), (2m+1)(|D|+1)/√ρ)/|K|` | BCIKS20 (ePrint 2020/654) Thm 7.2 with the Lemma 8.2 constant | 439.27 / 435.27 |
| FRI fold `i` (arity `t`, folded domain `D'`) | `(t − 1)·[(m+½)^7|D'|²/(2ρ^{3/2}) + (2m+1)(|D|+1)/√ρ]/|K|` | BCIKS20 Lemma 8.2, ethSTARK Thm 5 item 4 | 450.58 (arity 4) / 447.36 (arity 8) |
| FRI queries (133, 20-bit grinding) | `α^133 · 2^-20` | BCIKS20 Thm 8.3, ethSTARK Thm 5 item 5, Thm 6 | **256.42** |

Every hypothesis (integer `m ≥ 3`, `ρ = 2^-R`, a coset of a 2-smooth group, `η > 0`) holds; no up-to-capacity conjecture and not the BCHKS25 preprint is used. ethSTARK Thm 8 / Cor. 3 give the classical λ = min(255.42, (κ − 3)/2 = 199.93); the QROM figure is `min(256.42/2, κ/3)` = 128.21 (CMS19, ePrint 2019/834, constant taken as 1). Knowledge soundness in this regime: BGKTTZ23 (ePrint 2023/1071) Thm 6; the assumption A-Q3 (08 §8.5) covers this protocol in this regime.

The circuits are **dedicated AIRs**, not zkVM programs.

**Proof encoding (transaction, D199).** The `bytes` of a witness proof with `system_id = 1` (03 §3.5) are the Plonky3 0.9.0-rc.2 uni-STARK proof of the configuration above (`p3_uni_stark::Proof<Config>` of `kd_circuit::q128` since D350, which the epoch leaves of 4.5 also verify; `kd_circuit::config` is the V1 configuration, kept as a benchmark baseline), written field by field in the order below with these encodings:

- *field element* `F`: its 4-byte Montgomery representation `x · 2^32 mod p`, little-endian; it MUST be `< p`. *Extension element* `E`: its 16 coefficients as field elements, in basis order (5 with V1's quintic field). *Digest*: 13 field elements (12 with V1).
- *varint* (every list length and every `usize`): `v ≤ 250` is the single byte `v`; otherwise a marker byte followed by `v` little-endian in the **shortest** of `251 ‖ u16`, `252 ‖ u32`, `253 ‖ u64` that holds it. This is bincode 1.x's varint, neither LEB128 nor the canonical varint of 01 §1.1. Markers 254 and 255 are invalid.
- *Option*: the byte 0 (absent), or the byte 1 followed by the value. *List*: a varint length, then the elements. *Cap* (a Merkle commitment): a list of digests whose length is a power of two (1 with the parameters above).

```
TxProof      = trace: Cap ‖ quotient_chunks: Cap ‖ random: Option<Cap>
             ‖ trace_local: List<E> ‖ trace_next: Option<List<E>>
             ‖ preprocessed_local: Option<List<E>> ‖ preprocessed_next: Option<List<E>>
             ‖ quotient_chunks: List<List<E>> ‖ random: Option<List<E>>
             ‖ pcs_openings: List<List<List<List<E>>>>        (round, matrix, point, value)
             ‖ FriProof ‖ degree_bits: varint ‖ ood_pow_witness: F
FriProof     = batch_pow_witness: F ‖ commit_phase_commits: List<Cap> ‖ commit_pow_witnesses: List<F>
             ‖ input_openings: List<InputOpening> ‖ commit_phase_openings: List<FoldOpening>
             ‖ final_poly: List<E> ‖ query_pow_witness: F
InputOpening = opened_values: List<List<List<F>>> (query, matrix, row) ‖ MultiProof
FoldOpening  = sibling_values: List<List<E>> (query, sibling) ‖ MultiProof
MultiProof   = salts: List<List<List<F>>> (query, matrix, salt) ‖ sibling_hashes: List<Digest>
```

The encoding fixes only the bytes; the numbers of elements, the options present and the order of the sibling digests are checked by the verifier. Decoding MUST accept only the canonical encoding: at most `MAX_PROOF_BYTES` = 1 MiB (1 048 576 bytes, D385; 4 MiB before; consensus bounds the whole witness by `WITNESS_MAX`, 05 §5.1), no truncation and no trailing bytes, integers within their type, field elements `< p`, option tags 0 or 1, no list length beyond the remaining input, caps of a power-of-two length, and every varint in its shortest form; the decoded proof re-encodes to the input. The format is the one bincode 1.3.3 wrote with the options the codec used until D199 (little-endian, varint integers, trailing bytes rejected); since D199 it is implemented by the project's own encoder and decoder (`kd_circuit::codec`), with bincode only as a test oracle, and pinned by the vectors of `crates/kd-circuit/tests/vectors/`.

## 4.2 Transaction circuit (shape `n_in → 2`, `n_in ∈ {2, 8}`)

**Public inputs (the transaction statement)**

| Name | Type | Source |
|---|---|---|
| `pool_id` | field element | 1 in v1 |
| `root` | wide digest | `note_root` of the state `σ_a` after the resolved anchor height `a` (05 §5.3) |
| `nf[0..n_in]` | digests | transaction |
| `cm_out[0..2]` | wide digests | transaction |
| `fee` | 4 limbs | implied fee (03 §3.5) |
| `txid` | 16 field elements | `txid` bytes (48, SHA3-384), fixed-length packing (01 §1.1; D340) |

The statement is assembled by the verifier from chain data; nothing in it comes from the witness. Its field-element serialisation (public-input order) is the table order: `pool_id ‖ root ‖ nf[0..n_in] ‖ cm_out[0] ‖ cm_out[1] ‖ limbs(fee) ‖ pack_fixed(txid)`: `1 + 13 + 9·n_in + 26 + 4 + 16` = 78 (2→2) / 132 (8→2) elements (D343, D369).

**Private witness**

For each input `i`: `sk_i`, `d_i`, `v_i`, `rho_i`, `rcm_i`, Merkle path `path_i` (32 wide-digest siblings), leaf position `pos_i` (32 bits), flag `dummy_i`.
For each output `j`: `pd_j`, `v_j`, `rcm_j`.

**Constraints**

For each input `i`:

1. `ak_i = H(DS_AK, sk_i)`, `nk_i = H(DS_NK, sk_i)`
2. `ok_i = H(DS_OK, [0] ‖ ak_i ‖ nk_i)` (owner type 0, the only type consensus accepts; the owner-type element is the constant 0, D11, D390)
3. `pd_i = H(DS_PD, ok_i ‖ d_i)`
4. `cm_i = H(DS_CM, pd_i ‖ limbs(v_i) ‖ rho_i ‖ rcm_i)`
5. `nf[i] = H(DS_NF, nk_i ‖ rho_i)`
6. If `dummy_i = 0`: `MerkleRoot_node(cm_i, pos_i, path_i) = root` (MD2 `node` of 01 §1.2, two permutations per level, D371).
   If `dummy_i = 1`: `v_i = 0` (Merkle check not enforced).
7. `dummy_i` and the bits of `pos_i` are boolean.

For each output `j ∈ {0, 1}`:

8. `rho_out_j = H(DS_RHO, nf[0] ‖ [j])`
9. `cm_out[j] = H(DS_CM, pd_j ‖ limbs(v_j) ‖ rho_out_j ‖ rcm_j)`

Values:

10. Every limb of every `v_i`, `v_j` and of `fee` is in `[0, 2^16)` (decomposition into 16 boolean cells).
11. **Balance over the integers:** `Σ_i v_i = Σ_j v_j + fee`.
    With limb sums `S_in[k] = Σ_i v_i[k]` and `S_out[k] = Σ_j v_j[k] + fee[k]` (`k = 0..3`), the circuit enforces
    `S_in[k] − S_out[k] + c[k−1] = c[k] · 2^16`  for `k = 0..3`,  with `c[−1] = 0` and `c[3] = 0`.
    The carries `c[0..2]` are **signed** (a borrow is a negative carry). Each carry is range-checked as `c[k] + C ∈ [0, 2C)` with `C = 16` (sufficient for `n_in ≤ 8`: `|S_in[k] − S_out[k] + c[k−1]| < 9 · 2^16`). With these bounds no intermediate expression can reach `p/2`, so the field equations imply the integer equations.
    **Equality modulo p is not sufficient** and would allow inflation; an unsigned-only carry check would reject valid transactions; an unchecked carry would allow inflation.

`txid` and `pool_id` take part in no constraint; they are bound through the Fiat–Shamir transcript. The proof is a signature of knowledge of the witness over `txid`: this needs weak (true-)simulation-extractability, which reduces to adaptive QROM knowledge soundness and QROM zero knowledge of the proof under the conditions of 4.1 (assumption A-Q3, 08 §8.5, D141, `docs/design/q3-simulation-extractability.md`).

### Notes

- Inputs of one transaction may belong to different owners.
- Consensus (not the transaction circuit) checks that all `nf[i]` of a transaction are distinct and absent from the nullifier set (05 §5.4); the epoch transition proof (4.5) proves the same by inserting them into the nullifier tree.
- Tags, `enc_v` and first-contact ciphertexts are not checked by the circuit; they are bound by `txid` and cannot be altered by third parties. Whether they are *correct* only matters to the recipient; a payer can always make a payment undetectable, which is why payment proofs (07 §7.5) recompute them.

## 4.3 Dummy inputs and the trace layout

A dummy input uses fresh random `sk`, `d`, `rho`, `rcm` and `v = 0`. Its nullifier is computed by the same formula as a real one and is indistinguishable from it. A dummy never needs a Merkle path and cannot create value.

The constraint system is laid out in 16-row blocks (three permutations and one gap row each) with selectors that are short periodic columns (`docs/design/hw-wallets-multisig.md` §12.2); the layout is part of the AIR and fixed by the verifier keys (4.5.5).

**Size of the trace** (D343, D373, D390). An input segment is 28 blocks (79 permutations: 15 hash permutations including the squeeze permutations of `ok`, `pd`, `cm`, and two per MD2 Merkle level), an output 3 blocks (7 permutations), the tail 2 blocks (the fee check and the balance); the Merkle levels 0–29 of all inputs share one selector region of period 32 (three levels per two blocks), so the input segments need no period-512 pattern. The trace has 79 columns (state 24, auxiliary 24, registers 22: a 13-element and a 9-element digest register, on Merkle rows the 13-element feed-forward, the 2-element MD2 carry and the position bit; dummy flag, 4 value limbs, 4 running sums) and uses 2 · 448 + 2 · 48 + 32 = 1 024 (2→2, every row) / 8 · 448 + 2 · 48 + 32 = 3 712 (8→2) rows, i.e. heights 1 024 / 4 096 (`crates/kd-circuit/src/layout.rs`). The signature slot of D153 (191 blocks, 3 056 rows, and the 9-column auth-root register) was removed with owner type 1 (D390).

## 4.4 Assurance requirements

- The constraint systems MUST be specified in a machine-checkable form (e.g. Lean or an equivalent DSL) from which the AIR is generated or against which it is checked.
- Before mainnet: automated under-constraint analysis; differential testing between the witness generator and an independent reference implementation of the statement; external audit.
- The witness format keeps room for more than one proof (`n_proofs`, 03 §3.5, D10). A second, independently written circuit for the same statement is not planned (owner decision 2026-11-15, D194); the external audit above stays a mainnet gate.


## 4.5 Epoch circuits: transition proof and chain proof

Each epoch `E` is proven by two objects (D65, D70):

- the **transition proof `T_E`**: a binary tree of node proofs showing that the state `σ` at `last(E)` results from the state at `last(E − 1)` by applying the blocks of `E` with every state rule of 05 (transaction proofs verified in-circuit, nullifier tree, note tree, anchors, implied fees, weight, coinbase amounts and maturity), consistent with the headers. It is aggregator-internal and never on chain (except in the alternative of 4.5.6);
- the **chain proof `C_E`**: one small node proof that verifies `C_{E−1}` (for `E = 0` the base relation `B` takes its place) and the root of `T_E`. `C_E` is the on-chain `EpochProof` (`system_id = 2`, 05 §5.10).

The circuits do not compute PoW, timestamps, ASERT, medians, rewards or `F_min`: these are computed natively from headers (05 §5.7–5.8) and enter the circuit as **header records**; the circuit proves sums and equalities against them. Notation as in 05 §5.3 (`S12`, `limbs16_u64`, `limbs16_u128`, `σ_h`, `R_h`); `pack_fixed` is the fixed-length byte packing of 01 §1.1 (32 bytes → 11 elements).

### 4.5.1 Header records and accumulator

For every height `h` (genesis included), computed natively from the header chain:

```
rec_h = S12(DS_PREC, limbs16_u64(h) (4) ‖ pack_fixed(block_id_h) (16) ‖ R_h (13) ‖ limbs16_u128(F_min(h)) (8)
                     ‖ limbs16_u64(W'_h) (4) ‖ limbs16_u128(fees_h) (8) ‖ limbs16_u128(cb_total(h)) (8) ‖ [k_h] (1)
                     ‖ limbs16_u64(payout_0) ‖ … ‖ limbs16_u64(payout_3) (16))                      78 elements
```

`R_h` is the header's `state_root`; `F_min`, `W'_h`, `cb_total`, `k_h`, `payout_i` are those of 05 §5.7–5.8 (`payout_i = 0` for `i ≥ k_h`; header rules 4 and 5 give `0 ≤ cb_total(h) < 2^128` and `0 ≤ W'_h < 2^64`, 05 §5.4, so the limbs are well defined; for the genesis header the formulas of 05 §5.7–5.8 apply with `G(0) = 0` and `epochs_proven_{−1} = 0`, i.e. `k_0 = 0`, no claims, `cb_total(0) = 0`, D82). As everywhere in this document, an empty slot of a Merkle tree (`P_E`, `cbq_root`) is `0^13` at the leaf level only; nodes above empty slots are hashed normally (`node(0^13, 0^13) ≠ 0^13`).

`P_E` is the Merkle root over `REC_SLOTS = 1024` slots with nodes `S12(DS_PRECNODE, left ‖ right)`: slot `j` holds `rec_{h(j)}` with `h(j) = first(E) − ANCHOR_WINDOW + j` if `0 ≤ h(j) ≤ last(E)`, else the zero digest `0^13`. It covers the epoch and the `ANCHOR_WINDOW` blocks before it, so that anchors into the previous epoch resolve.

The **header accumulator** binds all epochs `0 … E`:

```
A_E = S12(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16_u64(E))        A_{−1} = 0^13          (30 elements)
```

A verifier computes `A_E` from the headers in time linear in their number.

### 4.5.2 The transition relation

`T_E` proves: **there exist block contents** for the heights `h = s(E) … last(E)` (`s(0) = 1`, else `s(E) = first(E)`) — for each block the commitments of the coinbase of block `h − COINBASE_MATURITY` (if `h ≥ COINBASE_MATURITY`), the transactions (shape, kind bits, fee tier, anchor height `a`, statement fields and transaction proof), the coinbase outputs `(pd, v)` and the length of `extra_nonce` — such that, starting from a state `σ_{s(E)−1}` with `R_{s(E)−1} = D_in`, for every block `h` in order:

1. **Maturity.** If `h ≥ COINBASE_MATURITY`: the given commitments re-hash (05 §5.3) to slot `(h − COINBASE_MATURITY) mod CBQ_SLOTS` of the queue and are appended to the note tree in order.
2. **Transactions**, each in block order:
   1. `max(0, h − ANCHOR_WINDOW) ≤ a ≤ h − 1`; `rec_a` is opened in `P_E`, and a state vector `σ_a` with `S12(DS_STATE, limbs16_u64(a) ‖ σ_a)` equal to the `R` of `rec_a` gives `root = σ_a.note_root`;
   2. `fee = FEE_TIERS[tier] · F_min(a) · nominal_weight(kind) < 2^64`, with `F_min(a)` from `rec_a` and `nominal_weight` of 05 §5.8 for the transaction's kind (shape, first-contact bits);
   3. `Verify_v1(statement, π) = 1` (the uni-STARK verifier of 4.1 with the transaction circuit's consensus parameters) for `statement = (1, root, nf[], cm_out[0..2], fee, txid)` with some `txid` (not bound to transaction bytes, 05 §5.10);
   4. every `nf[i]` is inserted into the nullifier tree in order (non-membership and insertion, 05 §5.3);
   5. `cm_out[0]`, `cm_out[1]` are appended to the note tree.
3. **Coinbase** (D76, 4.5.7). `n_out ≤ MAX_COINBASE_OUTPUTS`; with `k_h` and `payout_0 … payout_{k_h−1}` from `rec_h`, the outputs are `k_h` non-empty **payee groups** followed by the miner outputs: group `i` is `n_i` consecutive outputs, `1 ≤ n_i ≤ MAX_EPOCH_PAYEES`, group 0 starting at output 0, whose values sum to `payout_i` (each `v < 2^64`, exempt from `MIN_COINBASE_OUTPUT`, `v = 0` allowed); every later output (a **miner output**) has `MIN_COINBASE_OUTPUT ≤ v < 2^64`. For output `k` its commitment `cm` is computed from `(pd, v, h, k)` as in 03 §3.6; the commitments give `q_h`, which is written to slot `h mod 64`. The circuit does **not** check the payees' `pd` nor how a payout is split inside its group (native body rule, 05 §5.4, §5.7).
4. **Close.** With `rec_h` opened in `P_E`: all `k_h` groups are complete; the transactions' fees sum to `fees_h`; the coinbase values sum to `cb_total(h)`; `Σ nominal_weight + PERM_MULT · (varint_len(n_out) + Σ_{miner outputs k} (32 + varint_len(v_k)) + |extra_nonce|) = W'_h` with `|extra_nonce| ≤ 64` (the payee groups and the coinbase's payee section are covered by `EPOCH_PROOF_WEIGHT`, 05 §5.8); and `S12(DS_STATE, limbs16_u64(h) ‖ σ_h)` equals the `R` of `rec_h`.

The final state gives `R_{last(E)} = D_out`. Every state root of the epoch is thereby checked against the header records, i.e. against the headers' `state_root` fields once `P_E` is bound to the chain (4.5.4).

### 4.5.3 Transition tree

**Running state.** Inside an epoch the relations carry `ρ = (h, σ, acc)`. Its digest at a leaf boundary is

```
D(ρ) = R_h                                            if ρ is closed (after Close(h), or the start state)
D(ρ) = S12(DS_RUNSTATE, limbs16_u64(h) ‖ σ ‖ acc)      otherwise (106 elements with the 47-element σ of 05 §5.3; its own domain constant, D82)
acc  = limbs16_u128(fees_acc) (8) ‖ limbs16_u64(weight_acc) (4) ‖ limbs16_u128(cb_acc) (8) ‖ [out_index] ‖ [phase]
       ‖ q_new (13) ‖ q_mat (13) ‖ [matured_left] ‖ [grp] ‖ [grp_n] ‖ limbs16_u64(grp_acc) (4)   (55 elements)
```

`phase` is 1 (maturing), 2 (transactions) or 3 (coinbase); `q_mat` absorbs the maturing commitments of block `h − COINBASE_MATURITY` (`matured_left` of them still to come), `q_new` those of block `h`'s coinbase; `out_index` is the next coinbase output index; `grp` is the current payee group of the coinbase (`grp = k_h`: miner outputs), `grp_n` the number of its outputs so far and `grp_acc` the sum of their values (all three 0 after `Open(h)`; D76).

**Items.** The epoch is an item stream in chain order, starting from the closed state at `s(E) − 1`: per block `Open(h)` (`h ← h + 1`; read slot `(h − COINBASE_MATURITY) mod CBQ_SLOTS` and the number of maturing commitments), `Matured(cm)` × n, `Tx` × `n_tx`, `CoinbaseOut(k, g, pd, v)` × `n_out`, `Close(h)` — each implementing its part of 4.5.2; `Close(h)` and every `CoinbaseOut` open `rec_h` in `P_E` (for `k_h` and the payouts; a leaf opens it once per block it touches).

`CoinbaseOut(k, g, pd, v)` (group rule of 4.5.2 item 3): `g ≤ k_h` and `g ∈ {grp, grp + 1}`. If `g = grp + 1`, group `grp` is closed first: `grp_n ≥ 1`, `grp_acc = payout_grp`, then `grp ← g`, `grp_n ← 0`, `grp_acc ← 0`. Then, if `g < k_h` (payee output): `grp_n ← grp_n + 1 ≤ MAX_EPOCH_PAYEES`, `grp_acc ← grp_acc + v < 2^64`, no `MIN_COINBASE_OUTPUT` check and no weight; if `g = k_h` (miner output; with `k_h = 0` every output): `v ≥ MIN_COINBASE_OUTPUT` and `32 + varint_len(v)` is added to the weight. `Close(h)` requires `grp = k_h`, or `grp = k_h − 1` with `grp_n ≥ 1` and `grp_acc = payout_grp` (the last group then has no miner output after it).

**Item semantics (exact, D87).** `ρ` is *closed* in the start state and after `Close(h)`: it has no `acc` and `D(ρ) = R_h`. Every item checks its precondition; a violated precondition or bound (below) makes the leaf unprovable. With `CM = COINBASE_MATURITY`:

- `Open(h)` (ρ closed at `h − 1`, `h < 2^64`): a witness `m ≤ MAX_COINBASE_OUTPUTS` (the number of maturing commitments); `acc ← (fees_acc, weight_acc, cb_acc) = (0, 0, 0)`, `out_index = 0`, `phase = 1`, `q_new = 0^13`, `q_mat = S12(DS_CBQ, limbs16_u64(h − CM) ‖ [m])` if `h ≥ CM`, else `m = 0` and `q_mat = 0^13`, `matured_left = m`, `grp = grp_n = 0`, `grp_acc = 0`.
- `Matured(cm)` (phase 1, `matured_left ≥ 1`): `cm` is appended to the note tree (`note_count < 2^32` before); `q_mat ← S12(DS_CBQSTEP, q_mat ‖ cm)`; `matured_left ← matured_left − 1`.
- `Tx` (phase 1 or 2, `matured_left = 0`): 4.5.2 items 2.1–2.5 (`nf_count < 2^40` before every insertion); `fees_acc ← fees_acc + fee < 2^128`; `weight_acc ← weight_acc + nominal_weight(kind) < 2^64`; `phase ← 2`.
- *Coinbase start*, the first step of the first `CoinbaseOut` of block `h`, or of `Close(h)` if the block has no output (phase 1 or 2, `matured_left = 0`): a witness `o ≤ MAX_COINBASE_OUTPUTS` (the number of outputs); `q_new ← S12(DS_CBQ, limbs16_u64(h) ‖ [o])`, `matured_left ← o` (from here on the number of outputs still to come), `phase ← 3`.
- `CoinbaseOut(k, g, pd, v)` (phase 3, `matured_left ≥ 1`, `k = out_index`): the group rule above; `cm` from `(pd, v, h, k)` (03 §3.6); `q_new ← S12(DS_CBQSTEP, q_new ‖ cm)`; `cb_acc ← cb_acc + v < 2^128`; `out_index ← out_index + 1`; `matured_left ← matured_left − 1`; a miner output adds `PERM_MULT · (32 + varint_len(v))` to `weight_acc` (`< 2^64`).
- `Close(h)` (phase 3, `matured_left = 0`): 4.5.2 item 4 with `n_out = out_index`; if `h ≥ CM`, slot `(h − CM) mod CBQ_SLOTS` of `cbq_root` holds `q_mat` (item 1: the maturing commitments re-hash to the queue); slot `h mod CBQ_SLOTS` is overwritten with `q_new` (`= q_h`) and `cbq_root` updated; then `S12(DS_STATE, limbs16_u64(h) ‖ σ) = rec_h.R` and `ρ` is closed at `h`.

A boundary slot runs, each optionally and in this order, `CoinbaseOut`, `CoinbaseOut`, `Close(h)`, `Open(h + 1)`, `Matured`, `Matured`; a `CL` slot runs one `Matured` or one `CoinbaseOut`. The semantics fix every `D_j` of packing v1. Any item sequence that satisfies the preconditions proves; the circuit does not enforce the canonical packing (above).

**Node statement.** Every node proof of `T_E` exports the 58-element statement (no zero tail, D376)

```
D_in (13) ‖ D_out (13) ‖ P (13) ‖ limbs16_u64(E) (4) ‖ Y (13) ‖ [c] ‖ [d]
```

where `c` is the number of leaves under the node (1 for a leaf), `d` the level of the root of the tree the node belongs to (`2 ≤ d ≤ MAX_DEPTH`; equal in a node and its children), and `Y` the node's **positional payee digest** (4.5.7, D76, D83): `0^13` below the task level, otherwise a digest of the payout destinations of the payee positions in the node's subtree. The last 2 elements are zero; they keep one statement width for all relations. For the root: `D_in = R_{s(E)−1}`, `D_out = R_{last(E)}`, `P = P_E`, `c = n(E)`.

**Leaf relations** (on the unchanged leaf table profile of 4.5.5; every slot may be inactive, which is the identity on `ρ`):

| Leaf | Slots |
|---|---|
| `L2` | 2 boundary slots, one 2→2 transaction, 1 boundary slot, one 2→2 transaction, 1 boundary slot |
| `L8` | 2 boundary slots, one 8→2 transaction, 2 boundary slots |
| `BL` | 32 boundary slots |
| `CL` | 64 coinbase slots, each a `Matured` or a `CoinbaseOut` item |

A leaf exports `c = 1` and takes `d` as a public value (`2 ≤ d ≤ MAX_DEPTH`). It is a task position iff `d ≤ PAYEE_DEPTH + 1` (4.5.7); then it takes its prover's payout destination `pd` (a wide digest, witness; D338) and exports `Y = S12(DS_PAYEE, pd)`, otherwise it constrains `pd = 0^13` and exports `Y = 0^13`. A leaf may have no active slot (D83: credit no longer depends on the packing).

A **boundary slot** performs `Close(h)`, `Open(h + 1)` or both, with up to 2 inline coinbase outputs and 2 inline maturing commitments; larger coinbases and maturity lists continue in `CL` leaves. A 2→2 transaction thus fills one transaction slot of a leaf and an 8→2 transaction a whole leaf (05 §5.10 counts them as 1 and 2 against `MAX_EPOCH_LEAVES`).

**Canonical packing (packing v1) and tree shape** (D83). The leaf count `n(E)` and the shape of `T_E` are consensus; they follow from the epoch's blocks by this rule.

*Units.* For each block `h = s(E) … last(E)` let `m_h` be the number of commitments maturing in `h` (`n_out` of block `h − COINBASE_MATURITY`; 0 if `h < COINBASE_MATURITY`) and `o_h = n_out(h)`. The item stream is grouped into units of four kinds:

- `B` (one boundary slot): first `Open(s(E))` with the first `min(2, m_{s(E)})` `Matured` items; then for every `h < last(E)` the last `min(2, o_h)` `CoinbaseOut` items of `h`, `Close(h)`, `Open(h + 1)` and the first `min(2, m_{h+1})` `Matured` items of `h + 1`; last the last `min(2, o_{last(E)})` `CoinbaseOut` items of `last(E)` with `Close(last(E))`;
- `C` (one `CL` slot): one further `Matured` item, or one `CoinbaseOut` item before the last two of its block;
- `T2` / `T8`: one 2→2 / 8→2 transaction.

In chain order the units are `B`, then for every block `h`: `C × max(0, m_h − 2)`, the transactions of `h` in block order, `C × max(0, o_h − 2)`, `B` (one more `B` than blocks).

*Templates* (slot kinds of the leaf relations): `L2 = (B, B, T2, B, T2, B)`, `L8 = (B, B, T8, B, B)`, `BL = (B × 32)`, `CL = (C × 64)`.

*Greedy rule.* While units remain, one leaf is formed: let `r` be the number of `B` units at the head of the remaining sequence and `v` the first unit after them (none at the end). The template is `BL` if `r ≥ 3`; else `L2` if `v` is a `T2`; else `L8` if `v` is a `T8`; else `BL` if `r ≥ 1`; else `CL`. Its slots are then filled in order: a slot takes the next unit if that unit has the slot's kind, else it stays inactive. Every leaf receives at least one unit. `n(E)` is the number of leaves (computed natively, 05 §5.10); `D_j` (`j = 0 … n`) is `D(ρ)` at the end of the first `j` leaves (`D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}`).

*Shape.* Leaves are level 1. Position `(k, i)` exists iff `i · 2^(k−1) < n` and covers the leaves `[i · 2^(k−1), min((i + 1) · 2^(k−1), n))`; the root is `(d(n), 0)` with `d(n) = max(2, 1 + ⌈log2 n⌉)`; a position `(k, i)`, `k ≥ 2`, whose right child `(k − 1, 2i + 1)` does not exist is **padded**. A valid `T_E` has exactly this shape for `n = n(E)`: the inner relations enforce it through `c` and `d` (below) and the chain relation exports the root's `c` and `d`, which the verifier pins to `n(E)` and `d(n(E))` (4.5.4). The circuit does not check which items a leaf holds beyond the chaining of `ρ`: packing v1 also fixes the canonical leaf contents and boundaries `D_j`, which aggregator software uses to coordinate (07 §7.8), but any packing of the stream into exactly `n(E)` leaves gives a valid proof with the same positions and the same credit.

**Inner relations `I_k`, `k = 2 … MAX_DEPTH = 24`.** `I_k` verifies two node proofs of level `k − 1` in-circuit and checks `L.D_out = R.D_in`, `L.P = R.P`, `L.E = R.E`, `L.d = R.d = d` and `k ≤ d`; it exports `(L.D_in, R.D_out, P, E, Y, c, d)`. With a boolean padding flag the right child (a copy of the left) is ignored and `D_out = L.D_out`. **Shape:** unpadded, `L.c = 2^(k−2)` (a constant of `I_k`) and `c = L.c + R.c`; padded, `c = L.c`. By induction `c ≤ 2^(k−1)`, every left child is complete and padding occurs only on the right edge, so a root of level `d(n)` with `c = n` is the canonical tree of `n` leaves. `Y` is computed by the rule of 4.5.7 with its prover's `pd` (witness; constrained to `0^13` below the task level). The children's relation is pinned in-circuit: their preprocessing commitment must equal that of `I_{k−1}` (for `k = 2`: one of the four leaf commitments, chosen by one-hot witness selectors), and all other table metadata is fixed. The root of `T_E` is a proof of `I_{d(n)}` (an epoch of one leaf would use `I_2` with padding) over `n ≤ 2^(d−1)` leaves; since `n(E) < 2^23` for every epoch within `MAX_EPOCH_LEAVES` (05 §5.10), `I_24` suffices. Subtrees can be proven in parallel by different machines.

### 4.5.4 Chain relations `C` and `B`

The **chain statement** (58 elements, D376) is

```
limbs16_u64(E) (4) ‖ R (13) ‖ A (13) ‖ vk (13) ‖ Y (13) ‖ [n] ‖ [d]
```

`Y` is the positional payee digest of the epoch, the chain step bound to the root position's `pd` (4.5.7, D145); it replaces the former `limbs16(pd_agg)` (D76). `n` and `d` are the leaf count and the root level of the epoch's transition tree (D83).

**`C`** verifies two inner-profile proofs in-circuit:

1. `prev`, a proof of `B` or of the relation whose preprocessing commitment `K` (13 elements, the Merkle digest of the node geometry, 4.5.5) satisfies `S12(DS_VK, K) = vk` for the public input `vk` (`K` is a witness; one-hot over `{commit(B)` (a constant), `K}`; `DS_VK = 32`, 01 §1.2, D360; `vk` 13 elements, D377), with `prev.vk = vk` and `prev.E + 1 = E`;
2. `t`, a transition root: one-hot over the commitments of `I_2 … I_24` (selector `j` for `I_j`; the 23 commitments of 13 elements are a witness list `W` pinned by one constant `S12(DS_ROOTKEYS, W)`, since 299 constants do not fit the inner profile's constant table, D89, D360), with `t.E = E`, `t.D_in = prev.R` and `t.d = j` (the root's level is the tree's `d`);
3. the **boundary record**: the record at slot `ANCHOR_WINDOW − 1` of `t.P` (height `first(E) − 1 = last(E − 1)`, independent of `EPOCH_LEN`) is opened and its `R` equals `prev.R`, so the state at which `C_E` continues is the `state_root` of the header at `last(E − 1)` and not an open running state (D86);

and exports `E`, `R = t.D_out`, `A = S12(DS_HIST, prev.A ‖ t.P ‖ limbs16_u64(E))`, `vk`, `Y = S12(DS_PAYEE, pd ‖ t.Y)` with a `pd` chosen by its prover (witness), `n = t.c` and `d = t.d`. `prev.Y` (the payees of epoch `E − 1`, paid by that epoch's claim) is **not** used. The chain step has no payee position of its own (D145): the verifier computes `Y` with the `pd` of the root position `(d, 0)` (4.5.7), so only a proof whose `pd` equals the root's `pd`, which `t.Y` already binds, is accepted, and an honest prover sets it so. The circuit does not compare the two; the native rule does.

**`B`** (epoch 0) has the same tables and statement layout. It has a single slot, `t` (with strict table heights a one-slot relation has the structure of the template; the earlier ignored copy of `t` is not needed, P0, D88); it constrains `E = 0`, `t.E = 0`, `t.D_in = R_0` (a constant, 05 §5.3), `R = t.D_out`, `A = S12(DS_HIST, 0^13 ‖ t.P ‖ limbs16_u64(0))`, `t.d = j`, `Y`, `n` and `d` as in `C`; `vk` is free.

**Verification** (05 §5.10). The verifier checks the proof under the pinned key of `B` (`E = 0`) or `C` (`E ≥ 1`) against `limbs16_u64(E) ‖ state_root(last(E)) ‖ A_E ‖ VK_C ‖ Y ‖ [n] ‖ [d(n)]`, where `n` is the leaf count carried by the `EpochProof` (which a claim requires to equal `n(E)`, 05 §5.10), `Y` is computed natively from the positional payee list carried by the `EpochProof` (4.5.7), `VK_C = S12(DS_VK, commit(C))` is the 13-element digest of the pinned preprocessing commitment of `C` (a consensus constant, 52 bytes; D377, superseding the 12-element `VK_C` of D360) and `A_E` is computed from headers. Taking `vk` as a public input that the verifier pins avoids the self-reference of `C` containing its own commitment (cyclic recursion); `C` is built against a template of its own child structure, which is any relation with the inner profile and the 58-element layout (D376) (the in-circuit verifier depends on the child's table structure, not on its commitment).

Consequences: `R` is the `state_root` of a PoW-covered header; every block of epochs `0 … E` entered the proof through `rec_h` (block id, state root, economics), so a proof for another branch fails `A_E`, and a proof replayed for another epoch fails `E` and `A_E`; every payee position of the epoch is bound by `t.Y` (4.5.7), and the statement's `Y` has no input of its own (D145): whoever proves `C` anew from a `C_{E−1}` and a `T_E` root changes nothing that is paid, and the `T_E` root is shared only among its cooperating provers. Malleability of `C_E` itself: the outer proof is not zero-knowledge (D145 keeps it non-hiding), so the reduction of 08 §8.5 does not apply to it; but a mauled `C_E` is claimable only with a statement that some positional list matches, and since the chain step's `pd` is the root's, every such `Y` other than the original is the digest of a different root `t'` — a payout can be redirected only through a new `T_E` root, which rests on the recursion heuristic of Q17 (08 §8.5, §8.6). Security of unbounded recursion: 08 §8.6, Q17.

### 4.5.5 Proof system, parameters, keys and encoding

**Proof system** (D58, as amended by D361). Node proofs are non-ZK batch-STARKs (hiding was measured and not adopted, D145, 4.1) (Plonky3-recursion `BatchStarkProver`, vendored at a pinned commit with patches, D47) over KoalaBear with the degree-16 challenge field `X^16 − 3` and the Q128 proof geometry of 4.1 without salts: Merkle leaves `RateSqueezeSponge<π, 24, 11, 13>` and nodes `CompressionFunctionFromHasher<_, 2, 13>` (13-element digests), a rate-11 duplex challenger, the width-24 Poseidon1 permutation `π` (also in the epoch circuits' permutation table, which runs the rate-11 sponges by feeding lane 11 itself and computes `f` in one row, vendored patches 0013–0020). FRI: rate 1/8 (`log_blowup` 3), **162 queries** (D386; 285 before), 20 bits of query grinding, 8 bits before the batching challenge, 4 bits before every folding challenge, 4 bits before the LogUp challenges (D192); every grinding is also checked by the in-circuit verifiers, which likewise check the 20-bit query grinding of the Q128 transaction proofs in the leaves (D362). Folding arity 8, constant final polynomial. Table heights are fixed per relation family (strict profiles): leaves (`L2, L8, BL, CL`) `CONST 2^16, PUBLIC 2^11, ALU 2^18, permutation 2^17, recompose 2^12, statement 1` (D393; the largest, `L2`, uses 226 084 of the 2^18 ALU rows); inner-profile relations (`I_2 … I_24`, `B`, `C`) `2^12, 2^9, 2^20, 2^19, 2^14, 1` (D386, D393: the largest use 933 512 of the 2^20 ALU rows (`I_3 … I_24`) and 418 954 of the 2^19 permutation rows (`C`); `I_2` 910 253 / 416 316). Soundness (`refimpl/soundness/fri_soundness.py --regime johnson --m 20 --objective quantum`, BCIKS20 list decoding with multiplicity m = 20 as for transaction proofs, D384): QROM work-normalised **≥ 128.6 bits** (the pq128 target) on every node shape 2^17 … 2^22; 161 queries give 127.9 bits (D386; 285 queries in the unique-decoding analysis of D361). Measured proof sizes (`docs/benchmarks/epoch-q128.md` §7.4, D396): inner nodes 3 559 632 – 3 594 316 bytes (keygen samples and bench proofs), chain proofs (`B`, `C`) 3 568 472 – 3 583 916 bytes, ≥ 9 % below `MAX_EPOCH_PROOF_BYTES` = 3 955 917 (05 §5.1, D395; 3 951 412 under D388; 6.0 MB at the 285-query geometry of D361, V1 node proofs were ≈ 1.57 MB).

**Verifier keys.** The key of a relation is its canonical verifier artifact (relation descriptor, preprocessing commitment and layout, FRI parameters; vendored patch 0003). `SHA3-256("krado/v1/vkey" ‖ key)` (label `vkey`, formerly `epoch-key`, renamed because `epoch` is a prefix of it, 01 §1.6, D108) of each of the 29 relations (`L2, L8, BL, CL, I_2 … I_24, B, C`) and `VK_C = S12(DS_VK, commit(C))` (4.5.4) are consensus constants (`crates/kd-epoch/src/keys_v1.rs`, regenerated for D65, for the Q128 node geometry, D361, and for the leaf profile after D390, D394: `VK_C = daa80e3d…ab5d2f71`, 52 bytes; codec `artifact::custom_q128`, vendored patch 0016); keys are generated deterministically from the circuits and checked against the constants. The vendored recursion code is frozen: changing it changes the keys.

**Proof encoding.** The bytes of an `EpochProof.proof` with `system_id = 2` are the canonical node-proof artifact of the vendored artifact format (frame `"P3RCART\0"`, version, kind, tag, body length; the attached 58-element statement; the batch proof). Decoding is bounded (`MAX_EPOCH_PROOF_BYTES`, per-container limits), rejects non-canonical field elements and trailing bytes, and the decoded proof must re-encode to the same bytes. The attached statement must equal the one the verifier computed; metadata inside the proof is never trusted.

### 4.5.6 Alternative: sequential transition proofs (not selected after P0)

Normative **only if milestone P0** (the risk prototype of `docs/design/state-proofs.md` §11) had shown that the cyclic relation `C` cannot be built (user decision, D70). P0 built `C` (`docs/design/state-proofs.md` §13; its key and `VK_C` are pinned, 4.5.5), so 4.5.4 is normative and this alternative is kept for reference only. In the alternative there are no relations `B` and `C`; the on-chain epoch proof is the root of `T_E`, whose statement is the node statement of 4.5.3 (the same at every level):

```
D_in ‖ D_out ‖ P ‖ limbs16_u64(E) ‖ Y ‖ [c] ‖ [d]
```

`Y` is the root's positional payee digest `Y(d, 0)` (4.5.7) over the same list of `P(n)` entries; there is no chain step, so the root position is credited `U_INNER` only (`U_CHAIN` is unused).

`EpochProof.proof.bytes` = `d: u8` (`2 ≤ d ≤ 24`, the root's level) ‖ the node-proof artifact; the proof is verified under the key of `I_d` (every `d` is acceptable, so this byte is not a trust assumption) against `D_in = state_root(last(E − 1))` (`R_0` for `E = 0`), `D_out = state_root(last(E))`, `P = P_E` from headers, `c = n` and `d = d(n)` with `n` from the `EpochProof` (which must equal `n(E)`), and `Y` from the `EpochProof`'s positional list. Each epoch proof is then checked on its own against the headers (the chaining is through the headers' state roots); a syncing node verifies all of them (05 §5.10); the payee positions are bound by `Y` as in 4.5.7 (re-proving the root needs its two children), and malleability of the root proof, whose own `pd` is a free input of its statement, is excluded by no reduction (08 §8.5, Q17).

PoW, timestamps, difficulty and the header-derived economics stay outside every epoch circuit.

### 4.5.7 Payee positions and work credit (D76, D83)

The aggregator reward of an epoch (05 §5.7) is split **in the protocol** among the provers of the epoch's **payee positions**, in proportion to the work units of the positions (user decision D76, positional form of 2026-10-21). The shape of `T_E` is a function of `n = n(E)` (4.5.3), and so are the payee positions, their order and their units; the prover of a position chooses only its payout destination `pd`. Every payee node commits to the `pd`s of the payee positions in its subtree, the chain proof commits to all of them, and the claiming block publishes them (05 §5.4, §5.10). The chain step is not a payee position: its work is credited to the root position, and the chain proof binds the root's `pd` again (D145).

**Payee positions.** With `d = d(n)` the **task level** is `K = max(1, d − PAYEE_DEPTH)` (`PAYEE_DEPTH = 6`, 05 §5.1). The payee positions are

- the **task positions** `(K, i)`, `i < S = ⌈n / 2^(K−1)⌉` (so `S ≤ 2^PAYEE_DEPTH = 64`);
- the **upper positions**: every position `(k, i)` of the canonical tree with `K < k ≤ d`, padded ones included; the highest is the **root position** `(d, 0)`.

Nodes below the task level are not payee positions, and neither is the chain step (the proof of `C` or `B` of the epoch; D145, which removed the former *chain position*). Since `n ≤ 2^(d−1)`, level `K + j` has `⌈n / 2^(K+j−1)⌉ ≤ 2^(PAYEE_DEPTH − j)` positions, and there are at most `PAYEE_DEPTH + 1` payee levels, so the number of payee positions is

```
P(n) = Σ_{k=K}^{d} ⌈n / 2^(k−1)⌉  ≤  64 + 63 = 127 < 128 = MAX_EPOCH_PAYEES
```

by construction: the bound of D79 is a derived check, and no node can fail on it (`MAX_EPOCH_PAYEES` stays 128: it is also the payee-group bound of the leaf relations, 4.5.2, and lowering it would change their keys).

**Positional list.** The payout destinations of the payee positions in **level-major order**: the task positions `(K, 0) … (K, S − 1)`, then the positions of level `K + 1` from left to right, and so on up to the root `(d, 0)`, which is last. Position `(k, i)` has index `Σ_{k'=K}^{k−1} ⌈n / 2^(k'−1)⌉ + i`; the root position has index `P(n) − 1`. Entries may repeat (one prover may hold several positions).

**Payee digest.** A node knows its class from its relation's level `k` (a constant; leaves have `k = 1`) and the statement value `d` (4.5.3), which the relation decomposes one-hot (booleans `b_2 … b_24`, `Σ b_j = 1`, `Σ j · b_j = d`; the class flags are constant-coefficient sums of the `b_j`): an inner node (`k ≥ 2`) is an *upper* position iff `k ≤ d ≤ k + PAYEE_DEPTH − 1`, a *task* position iff `d = k + PAYEE_DEPTH`, and *below* the task level iff `d ≥ k + PAYEE_DEPTH + 1`; a leaf is a task position iff `d ≤ PAYEE_DEPTH + 1`, else below. The node exports

```
Y = 0^13                                   below the task level (pd constrained to 0^13)
Y = S12(DS_PAYEE, pd)                      task position                          13 elements
Y = S12(DS_PAYEE, pd ‖ L.Y ‖ R.Y)          upper position, unpadded               39 elements
Y = S12(DS_PAYEE, pd ‖ L.Y)                upper position, padded                 26 elements
Y = S12(DS_PAYEE, pd ‖ t.Y)                chain statement (C, B; 4.5.4)          26 elements
```

where `pd` is the node prover's payout destination (a 13-element wide digest, D369, a witness; for the chain statement it must be the root position's `pd`, which the native computation below enforces) and `L.Y`, `R.Y`, `t.Y` are the statement values of the children verified in-circuit. A task node ignores its children's `Y` (they are `0^13`). The `pd` of a payee position is bound by the node's public statement as the first input of its `Y` (for a task position `Y` is a commitment to `pd` alone); there is no separate `pd` field, which would add 8 statement elements (≈ 40 KB per proof, 4.5.5). The digests form a tree isomorphic to `T_E` above the task level, so the chain statement's `Y` is a function of `n` and the positional list only.

**Native computation.** Given `n` and a list of `P(n)` digests, a verifier computes `Y(K, i) = S12(DS_PAYEE, pd(K, i))`, then level by level upward `Y(k, i) = S12(DS_PAYEE, pd(k, i) ‖ Y(k − 1, 2i) ‖ Y(k − 1, 2i + 1))` if position `(k − 1, 2i + 1)` exists, else `Y(k, i) = S12(DS_PAYEE, pd(k, i) ‖ Y(k − 1, 2i))`, and finally the chain statement's `Y = S12(DS_PAYEE, pd(d, 0) ‖ Y(d, 0))` with the root position's `pd` (the list's last entry) used a second time: at most 128 sponge calls and 255 permutations. A chain proof made with any other `pd` matches no list whose root digest is its `t.Y` (D145).

**Work units** (05 §5.1, D78). The units of a position are a function of `n` and the position; they are neither a witness nor on chain:

- a task position `(K, i)` with `c_i = min(2^(K−1), n − i · 2^(K−1))` leaves is credited the work of its whole canonical subtree, its real leaves and inner nodes (padded nodes on the right edge included): `u = U_LEAF · c_i + U_INNER · Σ_{j=1}^{K−1} ⌈c_i / 2^j⌉` (`7 · 2^(K−1) − 5` for a full task; `U_LEAF` for `K = 1`);
- an upper position is credited `U_INNER`, except the root position `(d, 0)`, which is credited `U_INNER + U_CHAIN`: its own node and the chain step (D145).

`U_LEAF = 2` for every leaf (`L2`, `L8`, `BL`, `CL` share one table profile and therefore one proving cost), `U_INNER = 5` for every inner node `I_2 … I_24` (one profile at every level), `U_CHAIN = 5` for `C` or `B` (inner profile). They follow the measured single-thread prove times (leaf ≈ 15 s, inner ≈ 35 s, chain step ≈ 35 s on the build server, one unit ≈ 7.5 core-seconds; `docs/design/state-proofs.md` §5.2, §13.7; measured with Poseidon2 node proofs, before the second step of D191: with the Poseidon1 `π` the 16-thread prove times grew by ×1.50 (leaf), ×1.54 (`I_2`), ×1.61 (`B`) and ×1.55 (`C`), `docs/benchmarks/epoch-params.md` "Poseidon1 node proofs", so their ratios moved only slightly; the constants were not re-derived and are revisited with testnet data, owner decision 2026-11-19). An epoch's total is the work of every node of its canonical tree plus the chain step, `U(n) = U_LEAF · n + U_INNER · Σ_{k=2}^{d} ⌈n / 2^(k−1)⌉ + U_CHAIN < 7 · 2^23 + 2^7 < 2^26`.

**Security.**

- *Binding.* `Y` is a public value of every payee node (bound by Fiat–Shamir), each parent hashes its children's `Y` into its own, and every verifier recomputes the chain statement's `Y` from the published list. Changing the `pd` of a position, or the order or number of entries, therefore needs an `S12` collision or new proofs of that node, of every ancestor up to the root and of the chain step; the chain step alone changes no `pd` (its `pd` is the root's, D145). Re-proving a task position needs its two children (level `K − 1`, held by the task's prover) or the whole task; re-proving an upper position needs its children's proofs, which whoever assembled it holds.
- *Proportionality.* Every node of the canonical tree is credited exactly once — to the task position above it, or as an upper position — and the chain step once, to the root position, at fixed units per node, so each position's share is its share of the canonical work. Units are fixed by `n(E)`, a function of the blocks (05 §5.10), so no prover can inflate them with useless leaves or padding (D78's at-least-one-active-slot rule is retired).
- *What is lost.* Nodes below the task level carry no `pd`: whoever proves part of a task without its root is not paid by the protocol. A task's prover must prove the whole task or pay its helpers off-chain (a sub-pool, 07 §7.8). A full task covers at least 1/64 of the epoch's leaves (`n ≤ 64 · 2^(K−1)`); at 25 000 transactions per day it is 256 leaves, ≈ 3.5 core-hours.
- *Griefing.* An assembler of upper positions cannot strip or change task payees: the task positions' `Y` enter its node unchanged, and it can set only its own `pd` at the positions it proves; replacing a task's `pd` needs the task's level-`K − 1` proofs or the whole task re-proven. Upper positions are contestable by anyone holding their children's proofs (`U_INNER` each; the root position `U_INNER + U_CHAIN`, and whoever re-proves the root must also prove the chain step). The chain step itself pays nobody but the root's prover: anyone holding `C_{E−1}` and the root may prove it (so that the epoch is claimed), but cannot redirect its `U_CHAIN` (D145). A task prover that hands out proofs of nodes below its task position (in particular the two children) lets the recipient claim the task (07 §7.8).
- *Duplicates and competition.* Several positions may have the same `pd`; each position is paid its own output (05 §5.7). Duplicated work is not prevented: anyone can re-prove a position with its ancestors, or the whole epoch, under its own `pd`, and of competing chain proofs for an epoch only one is claimed (06 §6.3), as with competing blocks.

**Cost** (P0 measurements, `docs/design/state-proofs.md` §13). The P0 prototype's payee placeholder has the same form (`Y = S12(DS_PAYEE, children's Y ‖ pd ‖ …)`) and measured 2 Poseidon2 rows per leaf, 4 rows and 40 ALU operations per inner node, and 3 rows and 16 operations per `B` / `C`. With the class selection (all applicable sponge variants evaluated and one selected), the one-hot decomposition of `d` and the checks on `c`, a node needs ≲ 6 Poseidon2 rows and ≲ 200 ALU operations, against 105 235 rows and 701 169 operations used of 131 072 and 1 048 576 by the measured state-chaining inner node (165 queries) and comparable headroom in the leaves (`L2` 59 % ALU, 68 % rows). Profiles, the 56-element statement, proof sizes and verification times are unchanged. The sorted-list merge of the former D77 (≈ 390 rows and ≲ 50 000 operations per inner node, never built) no longer exists. *Measured* (ALU operations / Poseidon2 rows of the built relations, keygen after D132; capacity leaf 524 288 / 32 768, inner 1 048 576 / 131 072): `L2` 363 285 / 18 065, `L8` 418 287 / 11 417, `BL` 380 167 / 7 867, `CL` 290 851 / 4 800; `I_2` 708 251 / 94 358 (P0 `T`: 708 061), `I_3 … I_24` ≈ 734 500 / 99 968 (the child verifier of an inner-profile child is larger than that of a leaf), `B` 367 589 / 50 010, `C` 735 400 / 100 028 (70 % / 76 %); constants `C` 413 of 512 with the hash-pinned root list (D89). These counts are of the Poseidon2 table; after the second step of D191 (Poseidon1 table, same shape) and D193: `I_2` 726 459 ALU operations, `C` 757 910 / 102 668, inner-profile relations ≤ 72.3 % ALU / 78.3 % rows (`C`), constants ≤ 2 583 of 4 096 (`I_2`; `docs/benchmarks/epoch-params.md`).
