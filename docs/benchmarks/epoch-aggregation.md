# Epoch aggregation (recursive proofs): options, prototype, measurements (M8 research)

Prototype: `prototypes/epoch-agg/` (standalone Cargo workspace, not part of the main workspace).
Raw logs: `docs/benchmarks/epoch-aggregation-raw/`.

| file | content |
|---|---|
| `server-bench.log` | build server run: transaction proofs for both hash geometries, aggregation trees for every parameter set, thread scaling |
| `soundness.log` | `refimpl/soundness/fri_soundness.py` output for the child and aggregation parameter sets (`prototypes/epoch-agg/scripts/soundness.sh`) |
| `upstream-probe.log` | unpatched Plonky3-recursion examples at the pinned commit, quintic and ZK flags |
| `m8-heights-natural.log` | M8: natural table heights of the production relations (levels 1–5, `epoch-tool keygen --set v1-natural`) |
| `m8-keygen.log` | M8: generation of the 27 pinned verifier keys (`epoch-tool keygen --set v1`) |
| `m8-bench.log` | M8: production epoch trees m = 2 … 64, parallel jobs, 8 and 1 threads (`epoch-tool bench`) |
| `m8-upstream-tests.log` | M8: upstream Plonky3-recursion test shards on the patched tree |
| `s4-keygen.log` | S4: generation of the 29 D65 relations (`epoch-tool keygen --set v1`) |
| `s4-bench-16threads.log`, `s4-bench-8threads.log` | S4: per-node costs of the D65 relations (`tests/bench_nodes.rs`) |
| `s4-prover-e2e-test.log` | S4: `B_0 → C_1 → C_2` over a devnet chain under `ParamSet::TEST` (`tests/prover_epoch.rs`) |
| `s4-bench-final.log`, `s4-keygen-final.log` | S4 final: per-node costs at 32 and 8 threads, final key generation |
| `s5-bench-empty-epoch.log`, `s5-bench-transactions.log` | S5: epoch aggregation through the aggregator's scheduler, m = 0 … 10^4 (`crates/kd-aggregator/tests/bench_epoch.rs`, §12) |
| `s5-real-proof-tests.log` | S5: the real-proof aggregator tests under `ParamSet::TEST` (`tests/real_solo.rs`, `tests/real_overlay.rs`) |

**§10 contains the results of the M8 implementation** (`crates/kd-epoch`, `crates/kd-aggregator`;
D57 relations, superseded). **§11: the D65 relations of S4** (current relations). **§12: whole epochs through the S5 aggregator.**

**Every measurement in this document uses Poseidon2 node proofs** (before D191 step 2, D192 and
D193, 2026-11-17). Since then every node proof is proved and verified with the Poseidon1 `π`:
re-measured with `epoch-tool bench` at 16 threads (`epoch-params.md` §"Poseidon1 node proofs",
`epoch-aggregation-raw/d191-bench-poseidon1.log` against `d191-bench-poseidon2-main.log`):
leaf (stand-in) 7.44 s (×1.50), `I02` 18.50 s (×1.54), `B` 18.42 s (×1.61), `C` 18.79 s (×1.55),
node-proof verification 211–226 ms (≈ ×2.3), chain verification 296–310 ms (≈ ×1.8), peak RSS
≈ 6.0 GB (unchanged), `I02` proofs 1 558 336 – 1 570 096 bytes and `B` / `C` proofs
1 565 008 – 1 581 472 bytes (≥ 20.9 % below `MAX_EPOCH_PROOF_BYTES` = 2 000 000, D126), key
generation of the 29 relations 835 s. Proven soundness since D192: 129.30 bits (inner
relations) / 130.30 bits (leaves) at 165 queries (`epoch-params.md`). The per-transaction and
per-epoch costs below (core-seconds, hours per epoch) were not re-measured; scaled by these
ratios they are about 1.5–1.6× higher (`docs/state-of-project.md` A9).

## 1. Summary and recommendation

**Recommended path: option (b).** Vendor Plonky3-recursion at commit `3a69ba6` and apply a small
patch. Then port the transaction circuit to Plonky3 0.9.0-rc.2 and change the proof-internal hash
geometry of the transaction proof from 10-element to **12-element** Merkle digests.

The prototype shows that this works end to end:

* A **leaf node** verifies two real hiding-FRI (ZK) quintic uni-STARK transaction proofs
  in-circuit. These are U3 proofs: 128.5 proven bits, 51 periodic columns, salted Merkle
  leaves.
* **Internal nodes** verify two node proofs of a pinned child relation.
* The **root** binds `(E, S_E', pd_agg)`.
* Each node is a committed relation (`prepare_circuit`), verified by a `CircuitVerifier`
  against a statement commitment that the verifier recomputes natively.
* A depth-3 tree over 8 transactions verifies, and the negative checks reject:
  * a wrong statement;
  * swapped children;
  * a tampered child `txid` (rejected by the circuit itself);
  * a wrong `pd_agg`, `m` or `E` at the root.

Cost on the build server (36 vCPU Xeon E5-2695 v4), with the recommended sets U3 for
transactions and A2 for aggregation (both ≥ 128 proven bits):

| item | 36 threads | 8 threads | 1 thread | peak RSS |
|---|---|---|---|---|
| leaf node (2 tx proofs): witness + prove | 0.4 + 0.9–1.1 s | 0.4 + 2.15 s | 0.5 + 14.0 s | 1.6–1.8 GB |
| internal node (2 node proofs): witness + prove | 1.1 + 2.3–2.5 s | 1.05 + 5.3 s | 1.25 + 36.5 s | 4.5–5.0 GB |
| node proof size | 1.21 MB (leaf) / 1.29 MB (internal) | | | |
| node verify (1 proof, native) | 60–90 ms | | | |

For an epoch with m transactions this comes to about **26 core-seconds per transaction** (M8
research prototype, Poseidon2; see the note at the top for the Poseidon1 factors) with
single-threaded jobs, or 2.45 s of wall time per transaction on one 36-thread prover. The
final epoch proof is about **1.0–1.3 MB** (A3 / A2), see §6.

What the change costs elsewhere:

* **Transaction proofs** grow by 4–5 % (U3: 456–460 KB instead of 435–441 KB). Prove and
  verify times do not change.
* **Spec items for M8** (§8):
  * D35 changes from 10 to 12 elements for proof-internal Merkle digests;
  * the statement hash of 04 §4.5 is redefined over the rate-12 sponge;
  * batch-phase grinding is needed in the aggregation layer.

Not recommended:

* **(a) as is.** It cannot verify our proofs (§2).
* **(c) a custom verifier AIR on 0.8.0.** It would reimplement most of Plonky3-recursion: an
  estimated 3–6 engineer-months before audit (§4).
* **Switching the transaction proof to batch-STARK.** Unnecessary: after the patch the
  uni-STARK ZK path works.

## 2. Option (a): Plonky3-recursion as is

Pinned commit `3a69ba61f713c8400b14eb3d8f0e52caa13512c7` (2026-10-17, still `main` on
2026-10-21). It builds on the server in 9 min (`--profile optimized`).
`upstream-probe.log` confirms the M2 finding:

* `recursive_aggregation --quintic --zk` prints "--zk is not yet supported for KoalaBear quintic"
  and silently proves non-ZK children.
* `recursive_fibonacci --quintic --zk` does the same, without a warning.

Porting the transaction circuit to 0.9.0-rc.2 is trivial:

* the `p3-uni-stark` prover is unchanged, and the verifier only gained shape checks;
* `prototypes/epoch-agg/tx` compiles without code changes;
* all 22 circuit tests pass, including every negative test.

The ZK uni-STARK verifier itself is generic and supports quintic: `verify_p3_uni_proof_circuit`,
`HidingFriPcs` targets and `RecValHidingMmcs`. What breaks for our proofs:

| # | gap | evidence (upstream source at the pinned commit) | consequence |
|---|---|---|---|
| 1 | **No D=1 width-24 Poseidon2 table.** A quintic circuit holds one base element per lane (D=1). Binary Merkle on such a table needs `rate = capacity = width/2`. Only width 16 (8-element digests) exists for D=1 binary trees. | `circuit/src/ops/poseidon2_perm/config.rs:386` `validate_merkle_geometry`; `poseidon-circuit-cols/src/preprocessed.rs:126` (compact D=1 layout hard-coded to 16/8); `circuit_builder.rs:595` "only supports WIDTH=16" | Unpatched, a quintic proof is only recursion-friendly with **8-element digests**, which violates D35. Our M2 geometry (width 24, rate 14, 10-element digests) cannot be expressed at all, because rate ≠ capacity. |
| 2 | **Hiding-MMCS salts are never "claimed" on a D=1 table.** On D=4 tables a salt reaches the Poseidon lane through an ALU packing op. On D=1 tables it goes straight to the Poseidon CTL lane, so the WitnessChecks bus has no creator for it. | `circuit/src/circuit.rs:681`; `recursion/src/pcs/fri/targets.rs:1449,1498` | Preprocessing fails with `UnclaimedPrivateInput` ("hiding MMCS leaf salt"). This is the concrete "quintic ZK is not yet wired up". |
| 3 | **Periodic columns are missing from the layout** in `RecursiveAir::declares_interactions`. | `recursion/src/traits/air.rs:236` | Any AIR that reads periodic values panics while the circuit is built. Our transaction AIR uses 51 periodic selector columns. |
| 4 | **No batch-phase PoW in the in-circuit FRI verifier.** | `recursion/src/pcs/fri/targets.rs:2095` ("only accepts a zero batch difficulty") | Node proofs batch N_b ≈ 1 670 polynomials over 2^18–2^19 points. Without grinding before α the BCIKS20 batching term caps them at **124–126 proven bits** (§7). |
| 5 | OOD PoW is not verified in-circuit (`ood_pow_witness: _`). | `recursion/src/types/proof.rs:284` | Child proofs must use OOD grinding 0. The U sets do; the Johnson J sets (16/4/4 grinding) could not be recursed without another patch. |
| 6 | Custom statements. The trusted high-level API (`TrustedPreparedAggregation`) composes child statements only by concatenation or as `[initial, final, count]` state transitions. | `circuit/src/statement.rs` | Hashing statements into a Merkle tree (04 §4.5) needs a custom circuit on the low-level API. The prototype does this. |

Verdict: (a) is not possible without abandoning D35. It would also stay below 128 bits at the
aggregation layer.

## 3. Option (b): vendored and patched (implemented)

`prototypes/epoch-agg/vendor/fetch.sh` clones the pinned commit and applies
`vendor/patches/0001-quintic-hiding-d1-w24.patch`: 14 files, +447/−25 lines. The checkout itself
is git-ignored. The patch has four parts:

1. **D=1 width-24 Poseidon2 table** (`KOALA_BEAR_D1_W24`): rate 12, capacity 12, 12-element
   digests, R_P = 23 (Plonky3's reference constants, the same permutation π as everywhere else).
   * config constant and the `variant_name` / `from_variant_name` entries;
   * `KoalaBearD1Width24` params and AIR aliases (witness bus 1 and 5);
   * the compact-D=1 layout predicate is extended to (24, 12);
   * 30 mechanical prover-dispatch arms are copied from the D1 W32 variants;
   * `enable_poseidon2_perm_base_width_24`;
   * a width-generic D=1 challenger permutation (`duplexing_base`).
2. **Salt claiming**: each hiding-MMCS salt gets one ALU creator row (`salt · 2`, unused). On D≥2
   tables this is harmless.
3. **Periodic-column layout fix** in `declares_interactions`.
4. **Batch-phase PoW** in the in-circuit FRI verifier:
   * the `FriVerifierParams::with_batch_pow_bits` setter;
   * a batch-PoW witness target in `FriProofTargets`;
   * a `check_pow_witness` call before α;
   * the PCS domain separator binds `batch_pow_bits`, as the native verifier does.

   Plus `CommonDataTargets::preprocessed_commitment()`, so that a custom trusted circuit can pin
   the child's preprocessed commitment.

With the patch the transaction proof switches to the geometry the table supports
(`tx/src/config.rs`): width-24 Poseidon2, `PaddingFreeSponge<π, 24, 12, 12>` leaves,
`TruncatedPermutation<π, 2, 12, 24>` nodes, 5-element salts, and a `DuplexChallenger` with rate 12.
The AIR, its statement hashes (`Hs`, `H2`) and the soundness parameters are unchanged. The
statement hash keeps rate 14.

**Effort spent.** Locating the gaps, writing the patch and building the prototype took one working
session. The tests of the patch are the prototype's end-to-end runs plus its negative checks.
Upstream's own test suite was not run against the patched tree. That, and upstreaming the four
patches, are M8 tasks.

## 4. Option (c): a custom recursive verifier AIR on Plonky3 0.8.0 (estimate)

The work a verifier circuit must do per child proof was measured from the prototype's circuits.
This is what a dedicated AIR would have to implement as well. Values are Poseidon2 width-24
permutations and extension-field ALU operations per verified proof:

| child proof | Poseidon2 permutations | ext-field ALU ops | dominated by |
|---|---|---|---|
| transaction U2 (162 queries, lb 2) | 17.5 k | 194 k | per query: leaf hashing of 279 + 80 + 10 opened values (+ salts), 3 Merkle paths, 4 FRI rounds (arity 8) |
| transaction U3 (132 queries, lb 3) | 15.2 k | 164 k | same; about 11 k ALU ops are fixed (OOD evaluation of 771 constraints, 51 periodic columns) |
| transaction U4 (120 queries, lb 4) | 14.7 k | 153 k | same |
| node proof A2 (161 queries) | 44 k | 290–304 k | 6 tables, ~815 committed columns |
| node proof A3 (132 queries) | 34–37 k | 237–245 k | same |

A hand-written AIR would put one permutation in each row (≈ 240 columns, like the transaction AIR)
plus extension arithmetic rows. That is ≈ 2^14 permutation rows and 2^17–2^18 arithmetic
operations for each child, or ≈ 2^18 rows and 300+ columns for a 2-to-1 node. It would also need
its own transcript, FRI, salted-Merkle, DEEP and periodic-column gadgets, plus a second verifier
for its own proof format, so that internal nodes can recurse.

That is a reimplementation of most of Plonky3-recursion: an estimated 3–6 engineer-months before an
audit. Its only advantage, staying on audited 0.8.0, does not hold either: the recursion circuit
would itself be new, unaudited code. **Not recommended for v1.**

**Changing the transaction proof configuration instead:**

* **Batch-STARK instead of uni-STARK.** No gain. Upstream's ZK recursion covers quartic only.
  The quintic gaps (1)–(4) are the same for batch proofs. After the patch the uni-STARK path
  works.
* **8-element digests (width 16).** These would make (a) almost work: the unpatched upstream
  table plus fixes (2)–(4). They violate D35.
* **Johnson J sets.** About 2.5× cheaper to verify (60 or 48 queries), but they are
  non-normative under D6/D44 and need OOD grinding (gap 5).
* **12-element digests (chosen).** They keep D6/D44 (128.5 proven bits for U3, unchanged) and
  ZK. Measured cost on the server, median of 11 proofs (36 threads) or 5 (1 thread):

| set | proof bytes, 12-elem digests | proof bytes, M2 (10-elem) | Δ size | prove 36 thr | prove 1 thr | verify 36 thr | verify 1 thr |
|---|---|---|---|---|---|---|---|
| U2 | 515 541–521 781 | 498 661–504 261 | +3.4 % | 196 vs 192 ms | 438 vs 716 ms | 66.4 vs 65.8 ms | 88.7 vs 87.9 ms |
| U3 | 455 901–459 789 | 435 261–441 421 | +4.5 % | 196 vs 205 ms | 567 vs 610 ms | 64.9 vs 63.9 ms | 87.3 vs 87.6 ms |
| U4 | 442 365–449 085 | 419 861–427 541 | +5.2 % | 216 vs 231 ms | 714 vs 945 ms | 64.7 vs 64.1 ms | 86.8 vs 86.0 ms |

Times do not change: the differences are grinding noise. Single-threaded proving is dominated by
the 2^20 query grinding, a geometric random variable.

## 5. The prototype

Layout (`prototypes/epoch-agg/`):

| path | content |
|---|---|
| `tx/` | the 2→2 transaction AIR of `prototypes/plonky3-tx` ported to 0.9.0-rc.2, with the hash geometry as a feature: default rate 12 / 12-element digests; `m2-geometry`; `w16-geometry`. `src/bin/txbench.rs`. Tests: `tests/circuit.rs` (22). |
| `agg/src/geometry.rs` | circuit-side Poseidon2 table matching the transaction geometry |
| `agg/src/outer.rs` | aggregation-layer configuration (non-ZK `TwoAdicFriPcs`, quintic, same Merkle geometry) and the parameter sets T/TG/A1–A4 |
| `agg/src/node.rs` | leaf circuit: `verify_p3_uni_proof_circuit` ×2 + statement hash; `LeafProver` (prepare, run, prove); salted-path restoration from each child's transcript |
| `agg/src/inner.rs` | internal and root circuits: `verify_trusted_p3_batch_proof_circuit` ×2, child relation pinned (preprocessed commitment via `constrain_constant`, every non-statement table public value constant), node hash, optional root binding |
| `agg/src/statement.rs` | native and in-circuit statement commitment |
| `agg/src/main.rs` | `epoch-agg leaf\|tree [--depth D] --tx-set U2\|U3\|U4 --outer T\|TG\|A1..A4 [--threads N] [--iters N]` |
| `scripts/server_run.sh`, `scripts/soundness.sh` | reproduce the logs |
| `vendor/` | `fetch.sh` + patch |

**Statement commitment (prototype definition).** Spec 04 §4.5 uses `Hs` (additive absorb,
rate 14) and `H2` (inputs in lanes 0..20, feed-forward). The D=1 table can only chain permutations
over lanes 0..12 and carry lanes 12..24. Neither function maps onto it without many more
permutations and custom constraints. The prototype therefore uses the proof system's own sponge,
one table row per permutation:

```
Sponge12(x) = PaddingFreeSponge<π, 24, 12, 12>(x)                  12-element digest
s_i   = Sponge12([DS_STMT, len] ‖ statement(t_i))                   6 permutations for 2→2
node  = Sponge12(left ‖ right)                                      2 permutations
S_E'  = Sponge12([DS_STMTROOT] ‖ S_E ‖ [m])                         2 permutations
root statement = limbs16(E) ‖ S_E' ‖ limbs16(pd_agg)                4 + 12 + 16 elements
```

All exported values are the batch-STARK statement table's public values, so Fiat–Shamir observes
them. This satisfies the 04 §4.1 requirement that the epoch circuit absorb `(E, S_E', pd_agg)`.
`m` is a private input hashed into `S_E'`; the verifier recomputes `S_E'` with the true `m`.

**Trust model.** Each node circuit is fixed with `BatchStarkProver::prepare_circuit`, which commits
its preprocessed data. Verification uses the retained `CircuitVerifier` (relation + commitment +
statement layout) and the expected statement. The proof's own `stark_common` is ignored.

An internal circuit verifies children with the *child's* retained verifier. It constrains the
child's preprocessed-commitment targets and its fixed table public values to constants, so a
proof of any other relation is rejected. The circuit's own PUBLIC-table inputs are unconstrained
witness, and nothing outside the exported statement is trusted.

**Negative checks** run in every `leaf`/`tree` run:

* the verifier rejects a wrong statement and swapped children;
* a child statement with a changed `txid` makes the circuit itself fail: `WitnessConflict`,
  because the in-circuit transcript diverges;
* at the root, a wrong `pd_agg`, `m` or `E` is rejected.

The insecure functional sets (T, TG) also exercise the commit, batch and query grinding sites
in-circuit.

**Not prototyped:**

* padding of S_E to a power of two (§8, M8 item);
* serialization and the consensus `EpochProof` encoding;
* scheduling and distribution;
* the upstream test suite on the patched tree.

## 6. Measurements

Build server, run 2026-10-21 03:52–04:02 UTC:

* Intel Xeon E5-2695 v4 @ 2.10 GHz, 36 vCPU, 125 GB;
* rustc 1.99.1, `-C target-cpu=native`, release build;
* the server was otherwise idle.

Times are wall-clock for one node. "witness" is the circuit run, including Merkle-path
restoration; it is mostly single-threaded. Peak RSS is from `/usr/bin/time -v` for the whole
process, which holds all proofs of a tree. Full output: `server-bench.log`.

**Leaf nodes** (2 transaction proofs each; 36 threads unless marked):

| tx set | node set | ALU ops / Poseidon2 rows | witness | prove | proof | verify | RSS |
|---|---|---|---|---|---|---|---|
| U3 | A2 | 328 942 / 30 472 | 0.40–0.47 s | 0.90–1.08 s | 1.20–1.23 MB | 73–84 ms | 1.6–1.8 GB |
| U3 | A2, 8 thr | same | 0.40–0.44 s | 2.13–2.16 s | 1.21 MB | 68–89 ms | 1.6 GB |
| U3 | A2, 1 thr | same | 0.42–0.54 s | 14.0–14.1 s | 1.21–1.22 MB | 90–93 ms | 1.6 GB |
| U3 | A3 | same | 0.40–0.45 s | 1.45–1.60 s | 1.07–1.08 MB | 60–72 ms | 2.5–2.7 GB |
| U3 | A1 | same | 0.42–0.46 s | 0.72–0.74 s | 1.78–1.79 MB | 114–119 ms | 1.2 GB |
| U2 | A2 | 388 966 / 34 988 | 0.46–0.54 s | 1.29–1.35 s | 1.22 MB | 78–83 ms | 2.0–2.1 GB |
| U4 | A2 | 305 374 / 29 438 | 0.41–0.47 s | 0.76–0.80 s | 1.18 MB | 77 ms | 1.2–1.3 GB |

**Internal nodes** (2 node proofs each):

| children | level | ALU ops / Poseidon2 rows | witness | prove | proof | verify | RSS |
|---|---|---|---|---|---|---|---|
| A2 leaves (U3) | 2 | 573 649 / 87 768 | 1.04–1.15 s | 2.24–2.49 s | 1.29 MB | 79–87 ms | 4.7–4.8 GB |
| A2 level 2 | 3 | 608 103 / 88 734 | 1.11 s | 2.30–2.34 s | 1.29–1.30 MB | 82–87 ms | 4.9–5.0 GB |
| A2 leaves, 8 thr | 2 | same | 1.05 s | 5.29 s | 1.29 MB | 84 ms | 4.5 GB |
| A2 leaves, 1 thr | 2 | same | 1.25 s | 36.5 s | 1.28 MB | 81 ms | 4.5 GB |
| A3 leaves | 2 | 474 481 / 75 124 | 0.93 s | 2.50–2.66 s | 1.03 MB | 59–60 ms | 5.5–5.6 GB |
| A3 level 2 | 3 | 489 827 / 67 992 | 0.89 s | 2.58 s | 1.03 MB | 58 ms | 5.7 GB |
| A1 leaves | 2 | 924 057 / 136 670 | 1.77 s | 2.34 s | 1.89 MB | 118 ms | 4.5 GB |

**Shapes.** A node proof has 6 tables:

| table | height (leaf) | height (internal) | main + preprocessed + permutation columns |
|---|---|---|---|
| CONST | 2^13 | 2^9 | 5 + 7 + 10 |
| PUBLIC | 2^9 | 2^9 | 5 + 2 + 10 |
| ALU (4 lanes) | 2^17 | 2^18 | 95 + 59 + 50 |
| Poseidon2 W24 | 2^15 | 2^17 | 240 + 90 + 100 |
| recompose | 2^11 | 2^14 | 5 + 12 + 35 |
| statement | 2^0 | 2^0 | 12 + 13 + 65 |

**Convergence.** From level 2 to level 3 the shape is unchanged: the same table heights and
proof size, with +6 % ALU operations and +1 % permutations. Deeper levels should cost the same as
level 3. That still has to be confirmed up to the maximum depth.

**Circuit construction** (once per relation, cacheable): leaf 2.5–3.2 s, internal 4.2–5.7 s.
Preparation (commitment of the relation): 0.6–2.3 s.

**Upstream for comparison** (`upstream-probe.log`; non-ZK quintic, conjectured 124-bit parameters,
width 16, 8-element digests): a level-2 aggregation node takes 4.5–4.6 s and gives 281–299 KB
proofs. The 4–5× larger proofs here are the price of proven 128-bit parameters (161 instead of
54 queries), the wider W24 table and 12-element digests.

### Extrapolation to an epoch of m transactions

A binary tree over m transactions (m a power of two; padding adds at most one node per level)
has m/2 leaves and m/2 − 1 internal nodes. With U3/A2:

| prover | per transaction (amortised) | m = 7 200 (10 tx/block) | m = 72 000 (100 tx/block) |
|---|---|---|---|
| one 36-thread job | (1.4 + 3.5)/2 ≈ 2.45 s | 4.9 h | 49 h |
| 4.5 jobs × 8 threads on 36 vCPU | (2.55 + 6.3)/2/4.5 ≈ 0.98 s | 2.0 h | 20 h |
| 36 jobs × 1 thread on 36 vCPU (RAM: 36 × ≤ 5 GB = 180 GB, so ~25 jobs on 125 GB) | (14.5 + 37.7)/2 = 26 core-s → ≈ 1.0 s on 25 jobs | 2.0 h | 20 h |

* **Critical path:** ⌈log2 m⌉ ≈ 13–17 levels × 3.5 s, about one minute. The tree is
  embarrassingly parallel across machines, so an epoch (720 blocks, 24 h) is provable by one
  36-vCPU server up to ~70 000 transactions per epoch, and by k servers up to k times that.
* **Peak memory** per internal-node job is ≈ 5 GB; leaves need ≈ 1.6–2.7 GB.
* **Final epoch proof.** The root relation costs one internal node plus 2 permutations (it was added after the
  server run and verified locally with the functional sets only, so this is an estimate). Its
  proof is the size of an internal node: **1.29 MB with A2, 1.03 MB with A3** (native verify 60–90 ms,
  measured inside the prover process). Using A3 only for the root costs about +0.3 s
  of proving and saves 0.26 MB per epoch of permanent data (≈ 95 MB/year).
* **Per-transaction view:** each transaction proof is ~456 KB of witness. An epoch proof
  replaces m of them with ~1.0–1.3 MB, so the break-even is m ≈ 3.

## 7. Soundness

`soundness.log`; project calculator, default proven bounds (BCIKS20 unique decoding), 12-element
digests (κ ≈ 372 bits, hash term 184 bits).

**Children (transaction proofs):** unchanged by the geometry change.

| set | proven λ | bottleneck |
|---|---|---|
| U2 | 128.76 | query phase |
| U3 | 128.53 | query phase |
| U4 | 128.48 | query phase |

The QROM work-normalised values are 64.7–64.9 bits, as in M2.

**Aggregation layer.**

* Model: a non-ZK batch-STARK; 815 committed columns, N_b = 1 670 batched polynomials;
  constraint degree 3 (2 quotient chunks); tallest table 2^17 (leaf) or 2^18 (internal).
* Grinding: 20 bits before the queries, **8 bits before the batching challenge** (needs patch 4),
  4 bits per fold.
* Conservative placeholders for terms that are not bottlenecks: 10^4 constraints, 200 LogUp
  lookups into a 2^19-row table.

| set | log_blowup | queries | arity | λ at 2^17 | λ at 2^18 | λ at 2^19 |
|---|---|---|---|---|---|---|
| A1 | 1 | 263 | 8 | 128.15 | 128.15 | 127.29 |
| **A2** | 2 | 161 | 8 | **128.17** | **128.17** | 127.29 |
| A3 | 3 | 132 | 8 | 128.57 | 128.11 | 127.11 |
| A4 | 4 | 120 | 4 | 128.50 | 127.83 | 126.83 |

* Without batch grinding the pre-query ceiling is 125.2 bits (2^17) or 124.2 bits (2^18).
  Upstream's recursive verifier therefore cannot reach 128 proven bits at this scale.
* At 2^19 the conservative LogUp placeholder becomes the bottleneck. Measured nodes stay at
  2^18, so A2 and A3 meet 128 bits for every level measured.
* QROM (work-normalised, CMS19): 64.6 bits for A2, the same order as the transaction proofs.

**Caveats:**

* The calculator models a single-table uni-STARK. A multi-table batch-STARK with LogUp over
  shared buses needs a dedicated analysis in M8. That includes the exact lookup count and the
  optional lookup-phase grinding that p3-batch-stark 0.9 supports.
* Recursion is only as sound as the in-circuit verifier's faithfulness to the native one.
  Differential tests are required: every native rejection must be an in-circuit rejection.

## 8. Risks

1. **Unaudited dependency plus our patch.** Plonky3-recursion is explicitly "not for production"
   and changes daily (`main` moved through several commits during M2/M8). We depend on:
   * a pinned commit and a 447-line patch;
   * Plonky3 **0.9.0-rc.2** (a release candidate) instead of 0.8.0.

   Mitigation: vendor permanently, upstream the four fixes, and add an independent review of the
   recursion path to the audit scope.
2. **Consensus fixes the circuits.** Every relation (leaf, internal level k, root, padding
   variants) must be reproduced bit for bit by every node, because verifier keys are
   preprocessed commitments. Any upstream change to circuit building changes the keys. Use a
   vendored, frozen copy with key hashes in the spec and a startup self-check.
3. **Soundness analysis gaps.**
   * The multi-table LogUp analysis is not done (§7).
   * In-circuit OOD PoW is missing, so children must not grind OOD.
   * The batch-PoW patch is new code on the transcript path.
4. **Spec changes required** (decision-log entries for M8):
   * D35: proof-internal Merkle digests 10 → 12 elements, challenger rate 14 → 12. Transaction
     proofs grow +4–5 %.
   * 04 §4.5: statement-tree hash redefined over the rate-12 sponge (§5).
   * 04 §4.1: epoch proof parameters (A2, root possibly A3) and size ~1.0–1.3 MB.
5. **Padding.** S_E is padded with zero digests to a power of two, but padding leaves have no
   proof. M8 needs "one child + constant empty-subtree digest" variants per level (O(log m)
   extra relations), or a redefinition of padding in 04 §4.5.
6. **Resources.** Provers need ≈ 5 GB per internal-node job and 26 core-seconds per transaction
   (prototype estimate, Poseidon2; the D65 node proofs need ≈ 6.0 GB per job with 16 threads,
   `epoch-params.md`).
   This is fine for servers but not for phones or the mining critical path, which is intended
   (D3, D30).
7. **Fixed point not proven for large depth.** It was measured to level 3; the maximum depth is
   ~17–20 levels. The table heights must stay ≤ 2^18, or the parameters must be re-checked
   (A2 still holds at 2^19 except for the LogUp placeholder).
8. **Proof size.** ~1 MB of permanent data per epoch. That is acceptable (≈ 0.4 GB/year), but it
   is 4–5× the conjectured-parameter upstream numbers.

## 9. Implementation plan for M8

**Crate layout.** The workspace gets new members `crates/epoch` (library) and
`crates/epoch-prover` (binary, aggregator service). The patched recursion sources are vendored
as `third_party/plonky3-recursion/` (full copy of the needed crates: circuit, circuit-prover,
poseidon2-circuit-air, poseidon-circuit-cols, recursion) with the patch series in-tree.

```
crates/epoch/
  src/lib.rs        // public API below
  src/params.rs     // TX_PARAMS (U3), NODE_PARAMS (A2), ROOT_PARAMS (A3); soundness asserts
  src/geometry.rs   // D=1 W24 Poseidon2 table, LiftPermToQuintic
  src/statement.rs  // s_i, node, S_E', padding digests Z_k, limb encodings (native + circuit)
  src/leaf.rs       // Leaf2 (two tx proofs), Leaf1 (one tx proof + Z_0)
  src/inner.rs      // Inner2_k, Inner1_k (one child + Z_k) for k = 2..=MAX_DEPTH
  src/root.rs       // Root_k: Inner2_k / Inner1_k + (E, S_E', pd_agg) binding
  src/keys.rs       // deterministic relation construction, cached CircuitVerifiers,
                    //   KEY_HASHES pinned in the spec; self-check at startup
  src/proof.rs      // EpochProof encoding (system_id, depth, bytes), canonical, bounded
  src/schedule.rs   // subtree work units for distributed proving
crates/tx-circuit/  // the transaction AIR (from M2/M3), now on 0.9.0-rc.2 with 12-elem digests
```

**API:**

```rust
pub struct EpochStatement { pub epoch: u64, pub tx_statements: Vec<TxStatement>, pub pd_agg: [u8; 32] }
pub struct EpochProof { pub depth: u8, pub bytes: Vec<u8> }   // canonical; consensus 05 §5.10

/// Aggregator side. Proves leaves and internal levels in parallel (rayon / work units).
pub fn prove_epoch(
    epoch: u64,
    statements: &[TxStatement],
    proofs: &[TxProof],
    pd_agg: [u8; 32],
) -> Result<EpochProof, EpochError>;

/// Node side. Recomputes S_E' from the chain's statements and checks the root relation for
/// depth = ceil(log2 m); never trusts metadata inside the proof.
pub fn verify_epoch(stmt: &EpochStatement, proof: &EpochProof) -> Result<(), EpochError>;

/// Building blocks for distributed aggregators.
pub fn prove_subtree(level: u8, children: &[NodeOrTx]) -> Result<NodeProof, EpochError>;
pub fn statement_root(statements: &[TxStatement]) -> (Digest12, u32 /* m */);
```

**Work items, in order:**

1. Spec: write decision-log entries for D35 (12-element proof digests), the 04 §4.5 statement
   hash, the epoch parameters and padding. Update 05 §5.10 (`verify_epoch` against pinned keys
   by depth).
2. Move the transaction circuit to 0.9.0-rc.2 with the new geometry. Re-run the M2 negative tests
   and the benchmarks.
3. Vendor the recursion crates and patch. Run the upstream test suite (shards: fri_recursion,
   prepared_recursion, protocol_contracts) on the patched tree. Add regression tests for each
   patch: a periodic-column AIR, salted D=1 openings, the W24 table, batch PoW accept/reject.
4. Library:
   * leaf, inner and root relations with padding variants;
   * deterministic key generation and pinned key hashes;
   * `prove_epoch` / `verify_epoch`;
   * bounded, canonical proof decoding.
5. Tests:
   * end-to-end trees for m ∈ {1, 2, 3, 5, 8, 33};
   * tampered statement, child and proof bytes;
   * wrong depth;
   * cross-epoch replay;
   * differential native/in-circuit verification;
   * shape fixed point up to MAX_DEPTH.
6. Soundness: a multi-table LogUp analysis for the node AIRs, and enabling lookup grinding if
   needed. Document the QROM bounds.
7. Aggregator service: a subtree job queue and resumable state. Benchmarks for m up to 10^4 on
   the build server; target ≤ 26 core-s/transaction.
8. Upstream the patches to Plonky3-recursion; track the 0.9.0 final release.

## 10. Results of the M8 implementation

Implemented in `crates/kd-epoch` (relations, prover, verifier, keys), `crates/kd-aggregator`
(service) and `vendor/plonky3-recursion` (frozen, patches 0001–0003). Spec: 04 §4.5, 05 §5.10,
decisions D57–D59. Soundness and pinned keys: `docs/benchmarks/epoch-params.md`.

**Differences from the plan of §9.**

* One crate `kd-epoch` instead of `epoch` + `epoch-prover`; the transaction circuit stays in
  `kd-circuit`. The recursion crates are vendored as `vendor/plonky3-recursion/` (whole upstream
  tree with the patches applied in-tree, a separate Cargo workspace used through path
  dependencies).
* Padding without extra relations: leaf relations have pair / padded / single modes and inner
  relations a padding flag (witness flags; the copied child proof does not enter the digest).
  Both transaction shapes are covered by four leaf relations `L(a, b)` with equal table heights,
  and the level-2 relation accepts children of any of them (one-hot selection of the pinned
  commitment). Every node exports `S_E ‖ E ‖ S_E' ‖ pd_agg` (D57), so the top node of any depth is
  the epoch proof — 27 relations in total for depths 1 … 24.
* Verifier keys are small canonical artifacts (~500 B; vendored patch 0003) embedded in the
  binary and checked against pinned SHA3 hashes. Nodes never build circuits; key generation
  (which needs one real proof per level) is deterministic and reproduced by a test.
* Epoch proofs use the vendored artifact codec (bounded, canonical) instead of serde.

**Fixed point.** Natural table heights of the production relations (`m8-heights-natural.log`):
leaves `[2^17, 2^11, 2^17, 2^15, 2^11, 1]` for `L28/L82/L88` (`L22` is smaller and padded),
inner levels 2–5 all `[2^9, 2^9, 2^18, 2^17, 2^14, 1]`. The relations are prepared with exactly
these heights in strict mode, and key generation proves one node per level up to level 24 with
them (`m8-keygen.log`), so the shape is a fixed point up to `MAX_DEPTH`.

**Determinism.** Two key generations on the build server (36 and 8 threads, `-C
target-cpu=native`) and the regeneration test on the local desktop (no `target-cpu`) give
byte-identical keys.

### Measurements (build server, 36 vCPU Xeon E5-2695 v4, consensus parameters)

Per node (`m8-bench.log`; wall-clock, one job, witness generation "run" is single-threaded):

| node | threads | run | prove | proof bytes | peak RSS (process) |
|---|---|---|---|---|---|
| leaf (2 tx proofs) | 36 | 0.25–0.31 s | 1.11–1.21 s | 1 369 792 – 1 378 720 | 1.35 GB (one leaf relation) |
| leaf | 8 | 0.27–0.32 s | 2.26 s | 1.37 MB | |
| leaf | 1 | 0.31–0.34 s | 14.3–14.8 s | 1.37 MB | |
| inner (2 node proofs) | 36 | 0.87–1.06 s | 2.17–3.42 s | 1 446 992 – 1 463 552 | 3.5–4.3 GB (all relations of the run) |
| inner | 8 | 1.00 s | 5.29 s | 1.45 MB | |
| inner | 1 | 1.04 s | 34.4 s | 1.45 MB | |

Relation build + preparation (once per run and level): leaves 1.5–2.4 s each, inner levels
5.1–5.9 s (36 threads); 4.4–5.2 s / 12.0 s with one thread.

Whole epochs (36 threads; includes building the relations, ≈ 7–31 s):

| m | depth | prove (1 job) | 4 jobs | epoch proof | verify | peak RSS |
|---|---|---|---|---|---|---|
| 2 | 1 | 3.1 s | | 1 376 032 B | 92 ms | 1.35 GB |
| 4 | 2 | 19.8 s | | 1 458 080 B | 97 ms | 3.5 GB |
| 8 | 3 | 36.3 s | | 1 463 552 B | 102 ms | 3.8 GB |
| 16 | 4 | 60.4 s | | 1 460 864 B | 106 ms | 4.0 GB |
| 32 | 5 | 105.0 s | | 1 461 296 B | 112 ms | 4.2 GB |
| 64 | 6 | 189.5 s | 129.1 s | 1 451 168 B | 107–133 ms | 4.4 GB / 12.2 GB |

Verification time is native verification of the root proof (~0.1 s including decoding); the
first verification of a depth also decodes its key (sub-millisecond).

**Cost per transaction.** A tree over m transactions has ⌈m/2⌉ leaves and ≈ m/2 inner nodes:
≈ (1.4 + 3.3)/2 ≈ 2.4 s per transaction with one 36-thread job (m = 64: (189.5 − 31)/64 = 2.5 s),
≈ 1.6 s with 4 concurrent jobs (12 GB), and (14.8 + 35.4)/2 ≈ 25 core-seconds per transaction
single-threaded, matching the research estimate of §6 (D57 relations with Poseidon2; superseded,
see the note at the top).

Extrapolation (one 36-vCPU server, 4 jobs, ≈ 1.6 s/tx; 25 single-thread jobs within 125 GB at
≈ 1 s/tx): m = 7 200 (10 tx/block) ≈ 2–3 h, m = 72 000 (100 tx/block) ≈ 20–30 h — one server
keeps up with ≈ 50 000–80 000 transactions per day, more servers split subtrees. The critical
path is ⌈log2 m⌉ levels × ≈ 3.5 s plus relation builds (≈ 6 s per level), about 2 minutes for
m = 72 000.

**Weight.** The epoch proof is ≈ 1.46 MB of permanent data per epoch (≈ 0.53 GB per year at one
proof per day); it replaces m witnesses of 0.26–0.32 MB, so it pays for itself from m ≈ 6. Its
inclusion fee is `F_min · |EpochProof|` (05 §5.7).

### Upstream test shards on the patched tree

`epoch-aggregation-raw/m8-upstream-tests.log` (build server, `--release`, patches 0001–0004):

| target | result |
|---|---|
| `p3-recursion --test fri_recursion` | 88 passed |
| `p3-recursion --test prepared_recursion` | 54 passed, 2 ignored (upstream) |
| `p3-recursion --test protocol_contracts` | 135 passed |
| `p3-recursion --lib` | 497 passed, 3 ignored (upstream) |
| `p3-circuit` (lib + all tests) | all passed |
| `p3-circuit-prover --lib` | 164 passed |
| `p3-poseidon2-circuit-air` | 22 passed |

The first run (patches 0001–0003) failed two `p3-recursion --lib` fixtures
(`pcs::fri::targets::prepared_shape_tests::retained_*`): the batch-PoW witness target of patch
0001 adds a 30th public value that the counted shape validation did not count. Patch 0004 counts
it and updates the fixtures; it changes no circuit (the pinned keys are unchanged).

**D191 step 2 / D192** (Poseidon1 table, patches 0001–0010, `plonky3/0001`–`0009`;
`epoch-aggregation-raw/d191-upstream-tests.log`, 2026-11-17, `--release`):

| target | result |
|---|---|
| `p3-recursion --test fri_recursion` | 88 passed |
| `p3-recursion --test prepared_recursion` | 54 passed, 2 ignored (upstream) |
| `p3-recursion --test protocol_contracts` | 135 passed |
| `p3-recursion --test randomizer_in_quotient` | 4 passed (after porting it to the Poseidon1 W24 table: it still used the removed Poseidon2 W24 API and did not compile) |
| `p3-recursion --lib` | 497 passed, 3 ignored (upstream); patch 0010's extra public input (the LogUp witness) breaks no fixture |
| `p3-circuit` (lib + all tests) | 443 passed (lib), all test binaries passed |
| `p3-circuit-prover --lib` | 164 passed |
| `p3-poseidon1-circuit-air` | 21 passed |
| `p3-poseidon-circuit-cols` | 17 passed |
| `vendor/plonky3` `p3-poseidon1-air` | 8 passed (after adding the `PrimeCharacteristicRing` import its new test lacked) |


## 11. The D65 relations (S4): costs, timings, sizes

*Measured with Poseidon2 node proofs and the inner CONST table at 2^9 (S4, before D191 step 2,
D192 and D193). The current node-proof timings, sizes and soundness are in `epoch-params.md`
§"Poseidon1 node proofs" and summarised at the top of this document: proving is 1.50–1.61×,
verification ≈ 1.8–2.3× the values below; chain proofs 1 565 008 – 1 581 472 bytes against
`MAX_EPOCH_PROOF_BYTES` = 2 000 000 (D126).*

The D57 relations of §10 are replaced by the D65/D76 relations of spec 04 §4.5 (transition tree
`T_E` with leaves `L2, L8, BL, CL` and inner relations `I_2 … I_24`, chain relations `B`, `C`;
29 relations, keys in `crates/kd-epoch/keys/v1/`, parameters and soundness in
`epoch-params.md`). Raw logs: `epoch-aggregation-raw/s4-keygen.log` (key generation),
`s4-bench-16threads.log`, `s4-bench-8threads.log` (`tests/bench_nodes.rs`),
`s4-prover-e2e-test.log` (`tests/prover_epoch.rs`, `ParamSet::TEST`, `B_0 → C_1 → C_2` over
a real devnet chain, verified against the consensus chain statement).

Build server (54 cores since the upgrade, Xeon E5-2695 v4), **shared: load average 17–49
during the runs**, release build with `-C target-cpu=native`, `NodeParams::V1` (165 queries).
"16 / 8 threads" = `taskset -c 0-15 / 0-7` + `RAYON_NUM_THREADS`. Times are witness generation +
proving (the per-node API runs both); "cold" includes building and preparing the relation once
per process (≈ 2–3 s for a leaf, ≈ 6–9 s for an inner-profile relation).

**Relation sizes** (ALU operations / Poseidon2 rows; capacity leaf 524 288 / 32 768, inner
1 048 576 / 131 072; constants / public inputs):

| relation | ALU | Poseidon2 | consts | publics |
|---|---|---|---|---|
| `L2` (B, B, T2, B, T2, B) | 388 420 (74 %) | 18 343 (56 %) | 16 297 | 731 |
| `L8` (B, B, T8, B, B) | 430 894 (82 %) | 11 560 (35 %) | 63 955 | 678 |
| `BL` (B × 32) | 380 246 (73 %) | 7 903 (24 %) | 52 | 17 |
| `CL` (C × 64) | 290 930 (55 %) | 4 804 (15 %) | 49 | 17 |
| `I_2` | 708 251 (68 %) | 94 358 (72 %) | 429 / 512 | 408 / 512 |
| `I_3 … I_24` | ≈ 734 500 (70 %) | 99 968 (76 %) | 389–397 | 408 |
| `B` | 367 589 (35 %) | 50 010 (38 %) | 412 | 216 |
| `C` | 734 896 (70 %) | 99 991 (76 %) | 412 | 424 |

The leaf rows include the registry tree in `σ` (D102, D105: a 54-element `σ`, one registry
insertion per transaction slot, 12 539 ALU / 134 rows; before it `L2` 363 289 / 18 065, `L8`
418 295 / 11 417); the timings below were measured before the registry and are unchanged by it
(fixed profiles).

Gadgets (ALU / Poseidon2 rows): note append 3 507 / 64, nullifier insertion 14 728 / 163,
registry insertion 12 539 / 134,
record opening in `P_E` 581 / 37, implied fee 714 / 0; items: `Open` 584 / 1, `Matured`
3 396 / 66, `CoinbaseOut` (with its record) 1 704 / 45, `Close` (with its record) 2 151 / 96;
state part of a transaction 38 146 / 495 (2→2), 126 088 / 1 473 (8→2), on top of the in-circuit
transaction-proof verifier.

**Per node, final** (`epoch-aggregation-raw/s4-bench-final.log`: the final relations with the
registry tree and the boundary pin of `C`, pinned keys, load average 30–42 from other jobs;
every relation prepared before the timed proofs; run + prove of the per-node API):

| node | 32 threads | 8 threads | native verify | proof bytes |
|---|---|---|---|---|
| leaf (`L2` with two real 2→2, `L8` with a real 8→2, `BL`, `CL`) | 1.3–2.3 s | 2.5–3.4 s | 0.15–0.23 s | 1 464 640 – 1 484 320 |
| inner `I_k` | 3.5–4.7 s | 6.7–8.0 s | 0.16–0.17 s | 1 542 016 – 1 571 584 |
| chain `B_0` | 3.8 s | 6.4 s | | 1 563 280 – 1 566 256 |
| chain `C_1` | 4.5 s | 7.2 s | | 1 549 360 – 1 572 544 |

Building and preparing a relation once per process: leaf 1.1–1.9 s, `I_k` 6.4–6.9 s, `B` 3.0–3.6 s,
`C` 6.5–7.5 s; key generation of all 29 relations 253 s (32 threads) / 336 s (8 threads). Peak
RSS ≈ 2.1–2.7 GB with the four leaves prepared, ≈ 5.5–5.7 GB with three inner levels as well,
≈ 9.5–10 GB with everything resident (`Prover::release` / `with_inner_cache` bound it). The
36-thread runs of the benchmark request were taken with 32 threads (server rule above load 30).

Earlier runs (`s4-bench-16threads.log`, `s4-bench-8threads.log`: load 17–49, cold relations;
`s4-bench-36threads-quiet.log`, `s4-bench-8threads-quiet.log`: before the registry and the
boundary pin) agree within the load noise.

**Proof sizes.** Over every run of S4: leaves 1 459 456 – 1 488 400 bytes, inner nodes
1 548 016 – 1 576 000, chain proofs 1 548 688 – 1 573 744, **1.6 % below the
`MAX_EPOCH_PROOF_BYTES = 1 600 000` of that time** (raised to 2 000 000 by D126; since D191
step 2: `B` / `C` proofs 1 565 008 – 1 581 472 bytes, `epoch-params.md`). The 56-element statement, the `Y`/`c`/`d` checks and the
hash-pinned root list (D89) did not grow the proofs beyond P0 (§13.9 of the design: up to
1 566 304): the size is fixed by the profile and the statement width.

**Epoch cost.** With a leaf ≈ 2 s and an inner node ≈ 4 s (32 threads; 3 s / 7.5 s at 8
threads), an epoch of `n` leaves costs ≈ `n · 2 s + (n − 1) · 4 s` plus the chain step, i.e.
≈ 6 s per leaf at 32 threads (≈ 10.5 s at 8 threads); at 25 000 transactions per day
(≈ 15 500 leaves) ≈ 26 hours of one 32-thread job (≈ 45 hours of one 8-thread job), parallel over subtrees
(the per-node API, `kd_epoch::prover::Prover`, is what the overlay of `kd-agg-net` schedules).
These are shared-server numbers; the P0 measurements of `docs/design/state-proofs.md` §13.6
(idle server, 36 threads: leaf 1.3 s, inner 2.7 s) bound the quiet-machine cost.

## 12. Epoch aggregation through the aggregator (S5)

`crates/kd-aggregator/tests/bench_epoch.rs` proves synthetic epochs of the mainnet shape
(`EPOCH_LEN = 720`, `ANCHOR_WINDOW = 100`) under the consensus parameters (`ParamSet::V1`)
through the aggregator's own scheduler and backend (`solo::prove_alone`: the per-node backend
of the daemon, the on-disk store, native verification of every input proof, the daemon's
scheduling order). `m = 0` is epoch 0 (empty blocks) with the base chain step `B_0`; `m > 0`
is epoch 1 with `m` real 2→2 transactions (real V1 proofs over one shared note tree anchored at
height 700, in the first 80 blocks). Raw logs: `epoch-aggregation-raw/s5-bench-empty-epoch.log`
(`--inner-cache 4`, 16 threads), `s5-bench-transactions.log` (`--inner-cache 16`, 32 threads).

Build server, Xeon E5-2695 v4, **shared: load average 23–80 during the runs** (other concurrent
builds and tests; the full `scripts/check.sh` of S5 ran during the `m = 1000` part). "1×32" = one
job on a 32-thread pool, "4×8" = four concurrent jobs with 8-thread pools. Node times are
wall clock per node (witness generation, proving, native verification of the inputs and of the
result), mean over the run; "tree" is the wall time of all node jobs of `T_E`. For
`m ≥ 1000` the run stops after the first 200 node proofs (≈ half leaves, half inner nodes, in
scheduling order) and the whole tree is extrapolated from that throughput.

| m | n leaves | d | positions | config | nodes proven | tree time | leaf | inner | whole `T_E` | per tx | peak RSS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 23 | 6 | 47 | 1×16 | 47 | 564 s | 5.95 s | 17.5 s | 564 s (+ `B_0` 26 s) | – | |
| 0 | 23 | 6 | 47 | 4×4 | 47 | 568 s | 21.1 s | 52.5 s | 568 s (+ `B_0` 40 s) | – | |
| 100 | 70 | 8 | 143 | 1×32 | 143 | 895 s | 3.31 s | 8.81 s | 895 s | 8.95 s | 11.7 GB |
| 100 | 70 | 8 | 143 | 4×8 | 143 | 756 s | 10.9 s | 26.0 s | 756 s | 7.56 s | 16.5 GB |
| 1 000 | 520 | 11 | 1 045 | 1×32 | 200 | 1 225 s | 3.51 s | 8.56 s | ≈ 6 400 s (1.8 h) | 6.4 s | 16.5 GB |
| 1 000 | 520 | 11 | 1 045 | 4×8 | 200 | 799 s | 9.18 s | 22.8 s | ≈ 4 180 s (1.2 h) | 4.2 s | 18.0 GB |
| 10 000 | 5 020 | 14 | 10 044 | 1×32 | 200 | 1 138 s | 3.15 s | 8.02 s | ≈ 57 100 s (15.9 h) | 5.7 s | 18.0 GB |
| 10 000 | 5 020 | 14 | 10 044 | 4×8 | 200 | 767 s | 8.77 s | 22.0 s | ≈ 38 500 s (10.7 h) | 3.85 s | 21.9 GB |

Other costs: native replay and manifest of the epoch (packing v1, every transition rule, all
`D_j`) 0.23 s (`m = 0`), 0.46 s (100), 3.0 s (1 000), **30 s (10 000)**; generating the
synthetic data (10 000 real transaction proofs on 32 threads) 1 095 s; key generation of the 29
V1 relations 524 s (once; afterwards the key cache loads them in 2 s). Every proof stays below
`MAX_EPOCH_PROOF_BYTES`: node proofs ≤ 1 578 592 B, `B_0` 1 566 256 – 1 568 272 B.

Observations:

* **Per transaction ≈ 4–6 s of wall time on 32 threads of this shared server** (≈ 125–190
  core-seconds), dominated by the inner nodes (≈ one per leaf, 8 s each at 32 threads under
  load against 3.2–3.5 s per leaf); at `m = 10^4` an epoch is ≈ 11 h with four 8-thread jobs.
  This is ≈ 2× the S4 per-node estimate (§11: leaf 4 s, inner 5 s at 16 threads at lower load):
  the load average stayed at 30–80 throughout, so these are upper bounds; the overlay and
  several machines divide the tree (§4.2 of the design: only `C_E` is sequential).
* **Concurrent jobs pay off** (4×8 is 16–40 % faster than 1×32 for the same 32 threads): the
  witness generation, the input verification and the serial parts of each proof overlap. More,
  smaller jobs need memory: 4 jobs peaked at ≈ 22 GB with 16 prepared inner relations.
* **Inner-relation cache.** Each inner level is a different relation; with the default cache
  of 4 prepared relations, deep trees rebuild upper levels (6–9 s each) when the scheduler
  moves between levels. `--inner-cache 16` (≈ 18–22 GB peak with the leaves) removes the
  rebuilds; on this loaded server the measured difference was within the noise (inner 8.8 s vs
  9.6 s at `m = 100`).
* **Ahead of time.** The tree of an epoch can be proven from `last(E) + prove_depth` on, in
  parallel with earlier epochs; only the chain step (≈ one inner-profile node, 26–40 s cold
  here, `B_0`) waits for `C_{E−1}`. The real-proof devnet test (`tests/real_solo.rs`,
  `ParamSet::TEST`) shows epoch 1 being proven before `C_0` exists and five epochs claimed
  in order within 50 s.
* **The native side is cheap**: the replay of a 10 000-transaction epoch takes 30 s,
  ≈ 0.1 % of the proving time; witness generation for a leaf runs in a feeder thread that
  streams leaves in order (restarted from any leaf without building the earlier witnesses).
