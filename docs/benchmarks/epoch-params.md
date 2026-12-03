# Epoch-circuit parameters (v1, D58, D65, D191, D192)

Consensus parameters of the epoch circuits (spec 04 §4.5: the transition tree `T_E` and the
chain proof `C_E`, D65), their proven soundness, and the pinned verifier keys. Code:
`crates/kd-epoch` (`config.rs` `NodeParams::V1`, `system.rs` `ParamSet::V1`, `keys_v1.rs`).
Measurements: `docs/benchmarks/epoch-aggregation.md` §11 (§10: the superseded D57 relations).

## Parameters

| item | value |
|---|---|
| proof system | Plonky3-recursion batch-STARK (vendored, D47), non-ZK, KoalaBear, quintic challenge field `K` (`|K| = 2^154.9`) |
| commitments | `MerkleTreeMmcs` with `PaddingFreeSponge<π, 24, 12, 12>` leaves, `TruncatedPermutation<π, 2, 12, 24>` nodes (12-element digests, D45), no salts; rate-12 duplex challenger; `π` is the Poseidon1 permutation of the protocol (D191, since its second step also in the node proofs and their in-circuit table) |
| FRI | `log_blowup` 2 (rate 1/4), **165 queries** (D58 as amended), folding arity 8 (`max_log_arity` 3), final polynomial length 1 |
| grinding | 20 bits before the queries, 8 bits before the batching challenge (vendored patch 0001), 4 bits before every folding challenge, 4 bits before the LogUp challenges (D192, vendored patch 0010) |
| children | transaction proofs under `kd_circuit::ProofParams::V1` (D49), node proofs under the parameters above |
| leaf profile (log2 heights) | CONST 17, PUBLIC 11, ALU 17 (4 lanes), Poseidon1 W24 15, recompose 11, statement 0 |
| inner profile | CONST 12 (9 before D193), PUBLIC 9, ALU 18, Poseidon1 W24 17, recompose 14, statement 0 |
| relations | 29: leaves `L2, L8, BL, CL` (leaf profile), `I_2 … I_24`, `B`, `C` (inner profile); 56-element statements |
| tree shape | canonical tree of `n(E)` leaves, root level `d(n) = max(2, 1 + ⌈log2 n⌉)`, `MAX_DEPTH = 24` |

The profiles are those of M8/P0 (`epoch-aggregation-raw/m8-heights-natural.log`); every D65
relation fits them (D191 step 2, D193, `epoch-aggregation-raw/d191-keygen.log`: leaves ≤ 92.2 % of
the ALU (`L2` 483 471 of 524 288) and ≤ 61.5 % of the permutation rows, inner-profile relations
≤ 72.3 % / 78.3 % (`C`), constants ≤ 2 583 of 4 096 (`I02`; the in-circuit verifiers materialise
the 2 379 distinct constraint constants of the Poseidon1 table, D193); with Poseidon2 (S4): leaves
≤ 82 % / 56 %, inner ≤ 70 % / 76 %, constants ≤ 429 of 512; `epoch-aggregation.md` §11). Relations are
prepared in strict mode, so a circuit that outgrew its profile fails key generation instead of
changing shape. All four leaves have the same tables (every leaf has at least one recompose
row) and all inner-profile relations too, so a slot built from one template verifies any of
them (`slot::check_compatible`, `check_cycle`).

## Shape of the node AIRs (`epoch-tool analyze`)

All six tables are generic Plonky3-recursion tables; the relation (circuit) lives in their
preprocessed columns. Identical for every leaf and inner relation except the heights:

| table | main | preprocessed | permutation (ext) | lookups (tuples per row) | constraints (base + ext) | degree |
|---|---|---|---|---|---|---|
| CONST | 5 | 7 | 10 | 1 | 5 + 4 | 2 |
| PUBLIC | 5 | 2 | 10 | 1 | 0 + 4 | 2 |
| ALU | 95 | 59 | 50 | 18 | 120 + 21 | 3 |
| Poseidon1 W24 (`π`, D191; Poseidon2 before) | 240 | 90 | 120 | 33 | 278 + 36 | 3 |
| recompose | 5 | 12 | 35 | 6 | 0 + 9 | 2 |
| statement (D65, 56 elements) | 56 | 57 | 285 | 56 | 171 (44 elements: 88 + 47) | 2 |

Maximal LogUp tuple width 6. LogUp fractions over all tables (tuples per row × height):
3 586 092 (leaves), 9 146 924 (inner; 9 143 340 before D193 raised the inner CONST table to 2^12: −0.0006 bits of the LogUp term, `M = ⌈h / 2^18⌉ = 35` in the calculator unchanged). Quotient chunks: 2 for ALU and the permutation table, 1
otherwise. The Poseidon1 table of D191 (second step) has exactly the shape of the Poseidon2 table
it replaced (`tests/patches.rs` `p0001_w24_table_shape`: 24 inputs, 8 × 24 full-round outputs,
23 partial-round S-box outputs and the direction bit; 33 tuples of width 6; degree 3), so the
analysis below holds unchanged for it. Since vendored patch 0007 (capacity inputs for `H2`
rows) the table has 8 more input sends per row (33 tuples instead of 25, 120 permutation columns instead of 100, 36
instead of 28 extension constraints); the preprocessed layout is unchanged. Before the patch:
25 tuples, 3 323 948 / 8 094 764 fractions.

## Proven soundness (multi-table analysis)

Calculator: `refimpl/soundness/fri_soundness.py` (unique-decoding regime, BCIKS20 proximity
gaps, ethSTARK round-by-round accounting). Script: `crates/kd-epoch/scripts/soundness.sh`;
output: `epoch-aggregation-raw/d192-soundness.log` (before D192:
`h2patch-soundness.log`; before patch 0007: `m8-soundness.log`).

The calculator models one STARK. The batch-STARK is flattened conservatively:

* **Heights:** every table is treated as having the height of the tallest one (2^17 for leaves,
  2^18 for inner relations). FRI over a batch of mixed heights is at most as weak as a batch
  of the same polynomials all at the tallest height (shorter codewords enter the folding later
  and are padded by degree), so the FRI terms are upper bounds.
* **Columns:** all committed columns of all tables, extension permutation columns counted as
  5 base columns each: 609 + 5 · 450 = 2 859; batched polynomials
  `N_b = 2 · 2 859 + 5 · 8 = 5 758` (two opening points, quotient chunks).
* **Constraints:** all 612 constraints of all tables combined with one challenge (powers),
  degree 3.
* **LogUp:** the error of the LogUp identity is bounded by Schwartz–Zippel over all fractions
  of all buses together, `ℓ · h · S / |K|` with `h` = the total number of fractions above and
  `S = 6` the maximal tuple width (the tuple compression adds degree `S − 1` per fraction). This
  is the exact multi-table count (each table's own height), not `M · N_max`; the earlier
  placeholder (`M = 200` lookups over a 2^19 table, §7 of the research report) is replaced by it.

| relation family | ALI | DEEP | LogUp | FRI batching (+8 grinding) | FRI folds (+4) | queries (+20), 161 / 165 | proven λ, 161 / 165 queries |
|---|---|---|---|---|---|---|---|
| M8 inner (D57, superseded; 2^18) | 145.7 | 135.4 | 129.23 | 130.45 | 130.6 | 129.17 / 131.88 | **128.17 / 128.23** |
| M8 leaf (D57, superseded; 2^17) | 145.7 | 136.4 | 130.55 | 131.45 | 131.6 | 129.17 / 131.88 | **128.17 / 129.55** |
| D65 `I_2 … I_24`, `B`, `C` (2^18, 56-element statement) | 145.6 | 135.4 | 129.23 | 130.30 | 130.6 | 129.17 / 131.88 | **128.17 / 128.23** |
| D65 leaves `L2`, `L8`, `BL`, `CL` (2^17, 56-element statement) | 145.6 | 136.4 | 130.55 | 131.30 | 131.6 | 129.17 / 131.88 | **128.17 / 129.55** |

**D192 (2026-11-17): proof of work before the LogUp challenges.** The table above has no
grinding at the LogUp challenges and counts the LogUp error as `ℓ · h · S / |K|` with `S = 6`.
Plonky3 counts it as `h · (W + 2) / |K|` (`p3-lookup`, `W = 6`: the running-sum constraint adds
two to the degree), under which the inner relations had **127.81 bits** (LogUp term 128.81,
λ = term − 1). Since D192 every node proof grinds 4 bits before `(α, β)` (natively and in
the in-circuit verifiers, vendored patch 0010):

| relation family (165 queries) | LogUp, project count `S = 6` | LogUp, Plonky3's count `W + 2 = 8` | bottleneck | proven λ (either count) |
|---|---|---|---|---|
| D65 `I_2 … I_24`, `B`, `C` (2^18) | 129.23 + 4 = 133.23 | 128.81 + 4 = 132.81 | FRI batching 130.30 | **129.30** |
| D65 leaves `L2`, `L8`, `BL`, `CL` (2^17) | 130.55 + 4 = 134.55 | 130.14 + 4 = 134.14 | FRI batching 131.30 | **130.30** |
| (161 queries, either family) | | | queries 129.17 | 128.17 |
| D65 inner without D192, Plonky3's count | | 128.81 | LogUp | 127.81 |
| D65 inner one level taller (2^19), D192, Plonky3's count | | 127.81 + 4 = 131.81 | FRI batching 129.30 | 128.30 |

(bits of each round-by-round term; `λ = min − 1`.) Patch 0007 costs 0.17 bits of the inner and
0.11 bits of the leaf LogUp term (before: 129.40 / 130.66) and 0.05 bits of FRI batching; at 161
queries the query phase stays the bottleneck (128.17 unchanged), at 165 queries (D58 as
amended) the LogUp term is the bottleneck: inner 128.23 bits (before 128.40), leaf 129.55
(before 129.66). The D65 rows use the measured table
shapes with the statement table scaled to 56 elements (+12 main, +12 preprocessed, +60
permutation columns, +36 constraints). Hash term (Merkle, BCS16): 184.4 bits.
QROM (Chiesa–Manohar–Spooner, work-normalised): 64.6 bits, the same order as the transaction
proofs (D44).

Margins and dependencies:

* Without the batch-phase grinding of vendored patch 0001 the batching term caps the inner
  relations at 121.5 bits.
* One level taller (inner tables at 2^19) would drop to 128.30 bits (FRI batching, 165
  queries, D192; 127.2 bits before D192, LogUp term). The profiles are fixed and checked at key
  generation, so this cannot happen silently.
* Recursion is only as sound as the in-circuit verifier's agreement with the native verifier
  (D47 risk). The negative tests (S4: `tests/inner.rs`, `cycle.rs`, `verifier.rs`, `decode.rs`, `patches.rs`, `negative_rules.rs`, `leaf_*.rs`; M8: `negative.rs`,
  `pinning.rs`, `src/tests.rs`) check rejection of wrong statements, children of unpinned
  relations with the same tables and of other levels (in-circuit, `pinning.rs`), non-one-hot
  selectors, tampered children, wrong batch-PoW and LogUp-PoW witnesses (D192) and malformed bytes; a full differential test suite of
  the recursion stack remains an audit item.

## Pinned verifier keys

29 relations (`L2, L8, BL, CL, I02 … I24, B, C`), generated by
`epoch-tool keygen --set v1 --out crates/kd-epoch/keys/v1` with the real leaf relations
(regenerated 2026-11-17 for D191 step 2, D192 and D193; before for D155 and D132; first generated in S4,
`epoch-aggregation-raw/s4-keygen-final.log`, with the
boundary pin of `C` (D86), the hash-pinned root list `DS_ROOTKEYS = 31` (D89), vendored patches
0007/0008). Deterministic: two generations in one binary and two runs on different days
give identical bytes for an unchanged circuit (`tests/keys.rs` regenerates the leaves and `I02`
in the default suite and all 29 with `--ignored`). Each key is the canonical verifier artifact
of vendored patch 0003 (relation descriptor, preprocessing commitment and layout, parameter
descriptor). The fingerprints below (label `vkey`, D108) are consensus constants
(`crates/kd-epoch/src/keys_v1.rs`); this table was computed independently with Python's
`hashlib` from `crates/kd-epoch/keys/v1/*.key`.

`VK_C = commit(C)` = `c1442a7332e6db22a87a8433e8ea6837dffccf706831ac25b391967097b8a33506285455a6a6d900a43ae16f79db3e40` (regenerated 2026-11-17 for D191 step 2, D192 and D193: node proofs and the in-circuit table on the Poseidon1 `π`, 4 bits of LogUp grinding in the key descriptor, inner CONST `2^12`; `epoch-aggregation-raw/d191-keygen.log`, 835 s on 16 threads; before: `43024f74…638f6c4a`, D155)
(`kd_consensus::params::VK_C`; checked against `C`'s key by `EpochVerifier::self_check` at node
start).

| relation | key bytes | SHA3-256("krado/v1/vkey" ‖ key) |
|---|---|---|
| `L2` | 514 | `d7574b68c2c3fca85904ac6a1e47ebeb0f874914cd7dcf7f6f0d65e58c5af562` |
| `L8` | 514 | `ac8eb89ddc70be02c3caa3efac4a1de34494fd9ad95f02176810b8a30a007dd7` |
| `BL` | 514 | `caacf90e3e9ca7b615ccfa2af012788105ffd3cb49ccad2276b4284b7f34d08c` |
| `CL` | 514 | `def344732967071bdf7a24699ced6fbbd86efabdf17c96e0cf0a8ded11b74235` |
| `I02` | 514 | `a52f211e3564e87631357c99f8ed65967b6c12dc777322633a9f0e2304fbe12f` |
| `I03` | 514 | `1c9596f8c652169896486c72cd093701bd8b6d6279d1713c02cbd98613a2c90b` |
| `I04` | 514 | `ee3a5fd27270d7e807e5712bb72128c5c7c2faf9235bc59480ca0fc80cb39853` |
| `I05` | 514 | `dc1c39162eb8d6f433fdaf1c79d5cb2fec499842b65e9a3469ee0b05042011a3` |
| `I06` | 514 | `4b4645eddf9a59144738a3fa4023b7d109d25e109a282e4c70900bc609b4d818` |
| `I07` | 514 | `5576febf32f01cffa9af0443b5c3bb08dadb8df18caca5c3f841cbf77a5d06f9` |
| `I08` | 514 | `565860c7db680e56b445a35aaed3f6f7624ac3a734d69455f64b4ef175801c33` |
| `I09` | 514 | `7766c83c48f31ef0776942e875ff658b69abef7a52861021b467f09875bc35b7` |
| `I10` | 514 | `d52f9580f3f712fd3ad2a8613909bceb09fce012c2f7202c2f86a53949535b19` |
| `I11` | 514 | `3fa45dde03b02ea6c0e3b52d4afe2c5df480f0eb4e430952818586f1cd68b81d` |
| `I12` | 514 | `7094b00e8210e9d0c4f382358d8f06fb9ad017dffcb7546786bbb45f82cff403` |
| `I13` | 514 | `230d7af30f78cbd9710a4beaad10821ba9e09f1a640926095b41789a5dc938e6` |
| `I14` | 514 | `f4ebb00bcfa9c44bcfaae340e8bceeca9df79e61ca69c2c5445f9559336d677f` |
| `I15` | 514 | `99a0affcc59c564dc16171b6de204167990b8d8d76b2ac30d27ae0f704cff2d2` |
| `I16` | 514 | `2345c8dbffad548b8dd46ea64376331fe11371f397d517061ebacadb31db1706` |
| `I17` | 514 | `396a55d4f14f6d2f3716c6bbc664ba90cdb23c881fc7465ab6568e8f33142682` |
| `I18` | 514 | `8e93d3f325463848d57d79b295fe06ca5c1aaf063803558d9070fa6623de5517` |
| `I19` | 514 | `8f594f38a0d3d59205381d4af854233fe96a7c5908d4a93f196df32804095bde` |
| `I20` | 514 | `5c8cf6abca4a8d68c6dcb05dfcbd17aa10e0f126a3fd21df384465ba734e5311` |
| `I21` | 514 | `a483d200ce69fba53df9ab6fce41dab91f42597e379a872073704be21a1cc8b6` |
| `I22` | 514 | `7e2f9d2e1cd3a3bfeb0378cf7d9ecca74adf58dcfaffc171561302a673206b69` |
| `I23` | 514 | `38e2bd7debf2198d765a942175a32efac4027a5c0bdc67236ecb7f464959e5cb` |
| `I24` | 514 | `a921046cfbee848b5e7e6807252fca0b7c0eb26f49712b24c32212fd9fd36983` |
| `B` | 514 | `76ef7982052c8c1d84fffa99ab3f910f5cefdb64d219a64dfabf34da43e989af` |
| `C` | 514 | `33d8a2ed97031dcb31008bae57dbd0be79ed8be4a4d218b780fe621b4145badb` |

Tests: `crates/kd-epoch/tests/keys.rs` (embedded keys match the pins and decode, `VK_C =
commit(C) = kd_consensus::params::VK_C`, regeneration of the leaves and `I02`; all 29 with
`--ignored`; `v1_inner_and_chain_relations_fit_the_strict_profiles`: `I02`, `B`, `C` under the
strict V1 profiles, D193).

## Poseidon1 node proofs (D191 step 2, D192, D193): measurements

`epoch-tool bench --set v1 --levels 2 --reps 3` (stand-in leaves under the V1 leaf profile, real
`I02`, `B`, `C`), build server, 16 threads pinned to CPUs 32-47, the same day and load:
`build/main` historical-commit-069 (Poseidon2 node proofs, inner CONST `2^9`; `epoch-aggregation-raw/d191-bench-poseidon2-main.log`)
against this branch (`epoch-aggregation-raw/d191-bench-poseidon1.log`). Means over all repetitions.

| | Poseidon2 (before) | Poseidon1 (D191 step 2) | ratio |
|---|---|---|---|
| leaf prove (stand-in, leaf profile) | 4.95 s | 7.44 s | 1.50 |
| `I02` prove | 12.05 s | 18.50 s | 1.54 |
| `B` prove | 11.45 s | 18.42 s | 1.61 |
| `C` prove | 12.11 s | 18.79 s | 1.55 |
| node-proof verify | 88–102 ms | 211–226 ms | ≈ 2.3 |
| chain verify (`B_0`, `C_1`, `C_2`) | 166–179 ms | 296–310 ms | ≈ 1.8 |
| peak RSS while proving | 6 010 MB | 5 993 MB | 1.00 |
| `I02` proof | 1 555 360 – 1 569 808 B | 1 558 336 – 1 570 096 B | ≈ 1.00 |
| `B` / `C` proofs | 1 557 616 – 1 560 592 B | 1 565 008 – 1 581 472 B | ≤ 1.014 |
| real `L2` keygen sample proof | — | 9.6 s (`d191-keygen.log`) | |

All proofs stay ≥ 20.9 % below `MAX_EPOCH_PROOF_BYTES` = 2 000 000 (D126). The extra cost is the
native permutation: the dense Cauchy matrix in all eight full rounds of `π` (D191) makes every
Merkle commitment, Merkle-path check and challenger duplex of the prover and the native verifier
more expensive; the circuits themselves grew by ≈ 3 % (ALU: `I02` 708 251 → 726 459, `C`
735 400 → 757 910; permutation rows `C` 100 028 → 102 668). The proof-size change is within the
run-to-run variation of the opened Merkle paths plus the LogUp witness, which was already
encoded. Key generation of all 29 relations: 835 s (Poseidon2: ≈ 490 s, `s4-keygen-final.log`).

## Epochs with P2Pool blocks (PP9, 2026-11-20)

`BENCH_M= BENCH_P2POOL=0,1,8 BENCH_JOBS=1x32 cargo test --release -p kd-aggregator --test
bench_epoch -- --ignored --nocapture` (`e2e5` historical-commit-060 on `main` historical-commit-019): real V1 node proofs
(Poseidon1) of a synthetic 720-block epoch without transactions in which `k` blocks carry a
257-output P2Pool coinbase (`docs/design/p2pool.md` §5.2, §12.2); one job of 32 threads,
`-C target-cpu=native`, key cache (3 s). Build server: 36-vCPU VM (Xeon E5-2695 v4), 23 GB,
shared (load 18–28 during the run). Log: `epoch-aggregation-raw/pp9-p2pool-bench.log`.

| `k` | leaves (`n(E)`) | node proofs | transition tree | leaf (mean) | inner (mean) | peak RSS |
|---|---|---|---|---|---|---|
| 0 | 23 `BL` | 47 | 315 s | 2.81 s | 9.71 s | 8.6 GB |
| 1 | 24 `BL` + 8 `CL` = 32 | 63 | 400 s | `BL` 2.80 s, `CL` 2.84 s | 9.34 s | 9.3 GB |
| 8 | 32 `BL` + 64 `CL` = 96 | 192 | 1 146 s | `BL` 2.81 s, `CL` 2.75 s | 8.65 s | 11.7 GB |

A 257-output block costs 8 `CL` leaves (255 `C` units at mining and 255 at maturity) and up to
one `BL` leaf more: ≈ 85–104 s of one 32-thread job per P2Pool block. A `CL` leaf proves as fast
as a `BL` leaf. Largest node proof 1 585 984 B. The `k` = 0 row is also the first per-epoch
measurement with Poseidon1 node proofs: an epoch of 720 empty blocks takes ≈ 5.3 min of one
32-thread job (chain step not included; ≈ 18.8 s at 16 threads, §"Poseidon1 node proofs").
