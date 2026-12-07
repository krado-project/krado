# PQ128 formats: widths, ids and seed (plan)

Status: **plan and record** of the formats step (D337–D344). Scope: every
width and hash change of the pq128 brief except the proof system itself (`docs/design/pq128-consensus.md`) and
`kd-epoch` (its breakages are listed in `docs/design/pq128-widths-epoch.md`).
Models as in `docs/design/pq128.md` §1: Grover for preimages and keys, CNS for collisions (BHT
reported, not targeted). `30.989` bits per field element.

## 1. Decisions

Fixed beforehand (not reopened here): the widths, SHA3-384 and the 256-bit seed. Decided
here, each with its spec change and decision-log entry (range D337–D349):

| D-id | Decision | Spec |
|---|---|---|
| D337 | **Field widths.** Digest 8 → **9** elements (36 B; `sk`, `nsk`, `ss`, `ak`, `nk`, `rho`, `rcm`, `nf`); wide digest 10 → **11** elements (44 B; `ok`, `pd`, `cm`, note tree, nullifier tree); proof digest stays 12. `H2(a, b) = first11(π(a ‖ b ‖ 0^2) + (a ‖ b ‖ 0^2))`, still one permutation; nullifier-tree leaf `H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])` unchanged in form (9 + 2 = 11). `KDF_F` key draws of 8 elements become 9. | 01 §1.1–1.2, 02 §2.2, 03 §3.1, 05 §5.3 |
| D338 | **`ok` and `pd` are wide digests** (`DS_OK`, `DS_PD` output 11 elements). Settles `docs/design/pq128.md` §5.1: the AIR binds `nk` to a note only through `ok` and `pd` (C2/C3 → C4), so an `ok` or `pd` collision between two own key sets is a double spend; it is a collision bound, not a preimage bound. New row in 08 §8.2. | 01 §1.1, 02 §2.2, 08 §8.2 |
| D339 | **Authorization signature with a 264-bit digest.** `μ` = 11 elements (11 × 24 = 264 message bits, Grover 2^132), checksum 9 bits, **273 chains**; chain values, tree nodes, leaf and auth root 9 elements; the one-time-key compression absorbs **one chain end per permutation** (`acc ‖ e_k ‖ 0^6`, 9 + 9 + 6 = 24; two ends no longer fit); signer secret `ss` 9 elements; the randomizer `ρ` moves to `KDF_F("auth-rho", ss, q, n, txid, 4)` (the π form `[DS_WSK, q, 2^24 + n, ss, txid]` would need 3 + 9 + 16 = 28 > 24 elements). Encoding `q ‖ h ‖ ρ ‖ 273 × 36 B ‖ h × 36 B`. | 01 §1.2, 02 §2.8, 04 §4.2–4.3, 07 §7.13–7.14, 08 §8.2 |
| D340 | **SHA3-384 chain ids.** Every labelled hash of 01 §1.3 is SHA3-384 (one rule): `txid`, `wtxid`, `block_id`, `epoch_proof_id`, the SHA3 roots and `vkey` fingerprints are 48 B (zero leaf 48 B); truncated uses (`seed-checksum` 17 bits, `addr-checksum` 8 B, `shortid`) take a prefix. The plain SHA3-256 of the full address inside `eseed` (03 §3.3, a KDF input) and the non-consensus P2Pool / overlay hashes (06 §6.12, own tags) are unchanged. `pack_fixed(txid)`: 48 B → **16** elements. | 01 §1.1, §1.3, §1.6, 02 §2.1, 03 §3.5, 05 §5.2, 06 |
| D341 | **256-bit seed.** **26 words** = 286 bits: entropy 256 ‖ birthday 10 ‖ features 3 ‖ checksum 17 (first 17 bits of `SHA3-256("krado/v1/seed-checksum" ‖ payload_bytes)`, `payload_bytes` = the 269 payload bits in 34 bytes); `master = KDF("master", entropy (32 B), passphrase, 64)`. | 02 §2.1 |
| D342 | **Address and key encodings follow the widths** (no new fields): full address 44 + 1216 = 1260 B, deposit 76 B, IVK 76 B (`view ‖ ok`), FVK 1 + 32 + 32 + 36 + 36 = 137 B, mining key 76 B. | 01 §1.6, 02 §2.3–2.7 |
| D343 | **Transaction-circuit layout for the new widths** (statement 72 / 126 elements; signature slot of 273 chains; register and row layout in §5 below). | 04 §4.2–4.3 |
| D344 | **Block and state formats follow the widths**: header ids and roots 48 B (header 255–327 B), `σ` 42 elements / 168 B, nullifier order on 36-byte encodings (element 8 most significant), coinbase `pd` 44 B (bound 55 391 B), transaction sizes of 03 §3.5. | 03 §3.4–3.6, 05 §5.2–5.3 |

Kept: `d` (4 elements, unlinkability only), `ρ` of the signature (4 elements; the forger chooses
it freely, so it does not bound forgery), proof digests (12; CNS 2^148.8), the 8-byte tags and
masks, SHAKE256 key sizes (256 bits), X-Wing.


## 2. Widths and constants

| Item | Lives in | Old → new |
|---|---|---|
| `DIGEST_LEN` / `DIGEST_BYTES` | `kd-crypto/src/poseidon.rs:92`, `kd-core/src/field.rs:11` | 8 / 32 → **9 / 36** |
| `WIDE_LEN` / `WIDE_BYTES` | `kd-crypto/src/poseidon.rs:94`, `kd-core/src/field.rs:14` | 10 / 40 → **11 / 44** |
| `H2` zero padding | `kd-crypto/src/poseidon.rs` `h2` | `0^4` → `0^2` |
| `pd`, `ok` type | kd-crypto address, kd-core keys/types/payee, wallet | digest (32 B) → **wide** (44 B) |
| `PD_LEN`, `FULL_ADDRESS_LEN` | `kd-crypto/src/address.rs:32-43` | 32, 1248 → **44, 1260**; deposit/IVK/mining 64 → **76**; FVK 129 → **137** |
| `KDF_F` draws `spend`, `auth-nsk`, `auth-sign` | `kd-core/src/keys.rs` | 8 → **9** elements |
| `MSG_ELEMS`, `CSUM_BITS`, `N_CHAINS` | `kd-crypto/src/authsig.rs:47-57` | 6, 8, 152 → **11, 9, 273**; `N_PAIRS` removed (one end per compression) |
| `TXID_ELEMS`, `pack_fixed` of an id | `authsig.rs:63`, `kd-crypto/src/encoding.rs` | 11 → **16** |
| `D8` (signature values) | `authsig.rs:71` | → `D9` |
| signature length | `authsig.rs` `encoded_len` | `4885 + 32h` → **`9849 + 36h`** |
| SHA3 chain hash | `kd-crypto/src/kdf.rs:191-205`, `merkle.rs:17-20` | SHA3-256 / 32 B → **SHA3-384 / 48 B** (chain labels) |
| ids in types | `kd-core/src/ids.rs`, `types.rs:389-397` (`prev_id`, `tx_root`, `witness_root`, `epoch_root`) | `[u8; 32]` → **`Id = [u8; 48]`** |
| `MAX_HEADER_BYTES` / `MIN_HEADER_BYTES` | `kd-core/src/types.rs:32-34` | 263 / 191 → **327 / 255** |
| `MAX_COINBASE_BYTES` | `kd-core/src/types.rs:36` | 43 103 → **55 391** |
| `ENTROPY_BYTES`, `WORD_COUNT` | `kd-crypto/src/seed.rs:23-25` | 30, 24 → **32, 26**; checksum 11 → **17** bits |
| statement length | `kd-core/src/statement.rs`, `kd-circuit/src/layout.rs` `pv` | 62 / 110 → **72 / 126** |
| `σ` | `kd-consensus` state, 05 §5.3 | 40 elements / 160 B → **42 / 168 B** |
| nullifier order | `kd-consensus/src/imt.rs` | 32-byte LE integer → **36-byte LE integer** |

Unchanged: `PROOF_DIGEST_LEN` 12, `RATE` 12, the permutation, `DIVERSIFIER_LEN` 4, `RHO_LEN` 4,
`H_MAX` 20, tag/mask/`enc_v` 8 B, X-Wing sizes, `CHAIN_STATEMENT_LEN` 56.


## 3. Hash geometry

`H` absorbs `2 + len(x)` elements at rate 12. New lengths and permutation counts (01 §1.2):

| Use | `len(x)` old → new | Permutations old → new | Output |
|---|---|---|---|
| `ak`, `nk` | 8 → 9 | 1 → 1 | digest 9 |
| `ok = H(DS_OK, [t] ‖ X ‖ nk)` | 17 → 19 | 2 → 2 | **wide 11** |
| `pd = H(DS_PD, ok ‖ d)` | 12 → 15 | 2 → 2 | **wide 11** |
| `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` | 28 → 33 | 3 → 3 | wide 11 |
| `nf = H(DS_NF, nk ‖ rho)` | 16 → 18 | 2 → 2 | digest 9 |
| `rho = H(DS_RHO, nf_0 ‖ [j])` | 9 → 10 | 1 → 1 (12 absorbed, one chunk) | digest 9 |
| coinbase `rho`, `rcm` | 5 → 5 | 1 → 1 | digest 9 |
| `s_i = H(DS_STMT, statement)` (mock verifiers) | 62 / 110 → 72 / 126 | 6 / 10 → 7 / 11 | proof 12 |
| `R_h = H(DS_STATE, limbs16_u64(h) ‖ σ_h)` | 44 → 46 | 4 → 4 | proof 12 |
| header record `rec_h` (`pack_fixed(block_id)` 11 → 16) | 72 → 77 | 7 → 7 | proof 12 |
| payee digest `Y`: task / padded upper / unpadded upper | 8 / 20 / 32 → 11 / 23 / 35 | 1 / 2 / 3 → **2 / 3 / 4** | proof 12 |
| queue step `H(DS_CBQSTEP, q ‖ cm_k)` | 22 → 23 | 2 → **3** | proof 12 |
| running state `D(ρ)` (40 → 42-element `σ`) | 97 → 99 (if `acc` is unchanged) | 9 → 9 | proof 12 |
| statement-tree, queue-tree, record-tree nodes; `S_E'`; queue head; `A_E`; root keys | unchanged | unchanged | proof 12 |

The transaction circuit keeps its permutation counts per input (43) and per output (4); only
register widths change (§5). The epoch circuits gain permutations in the payee digests and the
queue step (listed in `docs/design/pq128-widths-epoch.md`).

Authorization signature (compression mode, not `H`; `ss` the signer's 9-element seed):

```text
chain step   F(k, x)          = first9(π([DS_WCHAIN, k, x, 0^13]))                    k < 273
leaf         acc_0 = [DS_WLEAF, 0^8],  acc_{k+1} = first9(π(acc_k ‖ e_k ‖ 0^6)) + acc_k,  leaf = acc_273
tree node    N(l, a, b)       = first9(π([DS_XNODE, l, a, b, 0^4]))                   l < 20
auth root    A(root, h)       = first9(π([DS_AUTH, h, root, 0^13]))                   h ≤ 20
digest       μ(q, ρ, txid)    = first11(π([DS_SIGMSG, q, ρ, pack_fixed(txid), 0^2]))  1 + 1 + 4 + 16 = 22
signer only  s_k(q)           = first9(π([DS_WSK, q, k, ss, 0^12]))
             ρ(q, n)          = KDF_F("auth-rho", ss (36 B), q, n, txid (48 B), 4)
```

Slot permutations: 1 + 273 steps + 273 compressions + 20 levels + 1 = **568** (was 250).


## 4. Byte formats

| Object | Old | New |
|---|---|---|
| nullifier on chain / `cm` on chain | 32 / 40 B | **36 / 44 B** |
| output plain / first contact | 56 / 1176 B | **60 / 1180 B** |
| transaction 2→2 plain / 2→2 one first contact / 8→2 plain / largest | 179 / 1299 / 371 / 2611 B | **195 / 1315 / 411 / 2651 B** |
| `txid`, `wtxid`, `block_id`, `epoch_proof_id`, SHA3 roots, `vkey` | 32 B | **48 B** |
| header (min / typical / max) | 191 / ≈ 213 / 263 B | **255 / ≈ 277 / 327 B** (xmrig blob limit 408 B) |
| coinbase output | `pd` 32 B ‖ varint | `pd` **44 B** ‖ varint; bound 43 103 → **55 391 B** |
| epoch-proof payee list | `n × 32 B` | `n × 44 B` |
| `σ` (P2P, snapshot) | 40 elements, 160 B | **42 elements, 168 B** |
| snapshot frontier / nullifier chunk entry | 40 B / 32 + 32 B | **44 B / 36 + 36 B** |
| full address / deposit / IVK / FVK / mining key payload | 1248 / 64 / 64 / 129 / 64 B | **1260 / 76 / 76 / 137 / 76 B** |
| characters (mainnet): `kdf` / `kdd` / `kdv` / `kdx` / `kdm` | 2020 / 126 / 126 / 230 / 126 | **2039 / 145 / 145 / 242 / 145** |
| seed phrase | 24 words | **26 words** |
| type-1 signature | `4885 + 32h` B | **`9849 + 36h`** B (`h ≤ 20`: ≤ 10 569 B) |
| statement (field elements) | 62 / 110 | **72 / 126** |

Weights: the nominal weights of 03 §3.5 depend on the byte sizes above and on `WITNESS_MAX`
(Q128, `docs/design/pq128-consensus.md`); the byte sizes here are inputs to its recomputation.


## 5. Transaction circuit layout

The permutation counts per input (43) and per output (4) do not change (§3); the input chunk
layouts do (`H` rate 12):

```text
NK, AK   [ds, 9, sk(9), 0 | 0^12]
OK1/OK2  [DS_OK, 19, t, X(9)] / [nk(9), state 9..24]                          X = ak or AR
PD1/PD2  [DS_PD, 15, ok(0..10)] / [ok(10), d(4), state 5..24]
CM1..CM3 [DS_CM, 33, pd(0..10)] / [pd(10), v(4), rho(0..7)] / [rho(7..9), rcm(9), state 11..24]
NF1/NF2  [DS_NF, 18, nk(9), rho(0)] / [rho(1..9), state 8..24]
H2       [left(11), right(11), 0, 0], output π(in)[0..11] + left
RHO_j    [DS_RHO, 10, nf0(9), j]  (12 absorbed, one chunk)
```

Columns (target, final numbers in `crates/kd-circuit/src/layout.rs`): `S` 24, `A` 24, `R` 16 → **22**
(`R_a = R[0..11]`, `R_b = R[11..22]`, each holds a wide digest; Merkle rows `R[0..11]` left child,
`R[11]` the position bit), `DM` 1, `V` 4, `ACC` 4, `AR` 8 → **9**: **88** columns (was 81). Range-check
rows keep their 64 bit cells in `S ‖ A ‖ R`.

Signature slot (was 84 blocks = 1344 rows):
- head: `MSG` (22 input elements, output `μ[0..11]`); the quotient bits and inverses of 11 elements
  take 88 cells, more than one gap row's `S ‖ A` (48), so the head gets a second block (two QB rows);
- chains: per chain `k` `STEP(k)` then `ABS(k)`, 2 permutations, 3 per block: 273 chains = 546
  permutations = **182 blocks** (pattern period 2 blocks = 3 chains); a digest element (24 chains)
  is 16 blocks, the checksum (9 chains) 6 blocks;
- path: 20 levels and `AUTH`, 7 blocks (unchanged).
- Total ≈ 2 + 182 + 7 = **191 blocks = 3056 rows**.

Trace heights: 2→2 used rows ≈ 3056 + 2·256 + 2·32 + 32 = 3664 → **4096** (was 1952 → 2048); 8→2
≈ 3056 + 8·256 + 96 = 5200 → **8192** (was 3488 → 4096). Both shapes double; the signature slot,
not the widths, forces it (even a free leaf compression leaves 295 slot permutations = 99 blocks,
and 2→2 would need 1584 + 608 > 2048 rows). Measured costs: §7.


## 6. Security levels after the change

Bits per element 30.989. Quantum: Grover for preimages, CNS (`2^{2n/5}`) for collisions, BHT
(`2^{n/3}`) reported.

| Property | Primitive after the change | Classical | Quantum |
|---|---|---|---|
| spending key from `ak`/`nk` (P1) | 9-element digest preimage | 2^278.9 | **2^139.4** |
| `ok`/`pd` collision → double spend (P9, D338) | 11-element wide digest | 2^170.4 | **2^136.4** CNS (2^113.6 BHT) |
| `cm`, note tree, nullifier tree (P5) | 11-element wide digest | 2^170.4 | **2^136.4** CNS (2^113.6 BHT) |
| type-1 authorization (P4) | 264-bit randomized digest, second preimage | 2^264 | **2^132** |
| chain linkage (P11) | SHA3-384 | 2^192 | **2^153.6** CNS (2^128 BHT) |
| seed (P12) | 256-bit entropy | 2^256 | **2^128** |
| unlinkability (P10) | PRF keyed by a 9-element `nk` | 2^278.9 | 2^139.4 |
| nullifier / `rho` collision (P8, self-harm) | 9-element digest | 2^139.4 | 2^111.6 CNS (not targeted: harms only its author) |
| proof digests, `H` capacity (P6) | 12 elements | 2^185.9 | 2^148.8 CNS (2^124.0 BHT, not targeted) |


## 7. Work units and status

| Unit | Files | Status |
|---|---|---|
| plan, spec 01–05, 07, 08, decision log | `spec/`, this file | open |
| kd-crypto, kd-core | `crates/kd-crypto`, `crates/kd-core` | compiles (`check --tests`), tests and vectors open |
| consensus state | `crates/kd-consensus` (not `params.rs`, `weight.rs`) | lib compiles; tests open |
| transaction AIR | `crates/kd-circuit` (`layout`, `air`, `trace*`, `witness`, `testkit`, `tests*`, examples, scripts, proof vectors); in `stark.rs`, `config.rs`, `q128.rs` only width-forced lines | open |
| wallet, CLI, wallet RPC | `crates/kd-wallet*`, `fuzz/fuzz_targets/wallet_*` | open |
| node and network sweep | `kd-node`, `kd-p2p`, `kd-p2pool`, `kd-stratum`, `kd-pow`, `kd-storage`, `kd-agg-net`, `kd-aggregator`, `kd-split`, their fuzz targets, `contrib/xmrig` (check) | open |
| kd-epoch stopgap (compile only, one commit) | `crates/kd-epoch` | after the AIR compiles |
| refimpl and vectors | `refimpl/`, `crates/*/tests/vectors` | open |
| epoch breakages | `docs/design/pq128-widths-epoch.md` | open (list only) |
