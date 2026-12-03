# Vendored dependencies

## `plonky3-recursion/` — Plonky3-recursion (D47)

Upstream: <https://github.com/Plonky3/Plonky3-recursion>, commit
`3a69ba61f713c8400b14eb3d8f0e52caa13512c7` (2026-10-17), MIT OR Apache-2.0
(`plonky3-recursion/LICENSE-MIT`, `LICENSE-APACHE`). The tree is the upstream checkout without
`.git/`, `.github/`, `book/` and the repository-local `.gitignore`, with the patch series of `patches/` applied **in-tree**. Its cryptographic implementation and parameter set are
consensus-critical (the epoch circuit's verifier keys are pinned, spec 04 §4.5): they must stay
frozen bit for bit; any circuit/key-affecting change requires regenerating and re-pinning the keys
(`epoch-tool keygen`, `crates/kd-epoch/src/keys.rs`).

| patch | content |
|---|---|
| `0001-quintic-hiding-d1-w24.patch` | the M8 research patch (`docs/benchmarks/epoch-aggregation.md` §3), rewritten for D191 step 2: the D=1 width-24 **Poseidon1** table `Poseidon1Config::KOALA_BEAR_D1_W24` (12-element digests) with the Poseidon authors' reference instance for KoalaBear, `t = 24` (`p3_poseidon1_circuit_air::KoalaBearD1Width24`: `x^3`, `R_F = 8`, `R_P = 23`, Grain round constants = `KOALABEAR_POSEIDON1_RC_24`, the Grain **Cauchy** matrix in the full rounds and its sparse Appendix-B form in the partial rounds, built like `kd_crypto::poseidon::layer_constants`), bus-1 / bus-5 AIR variants and prover wiring, `CircuitBuilder::enable_poseidon1_perm_base_width_24`, `add_poseidon1_perm_for_challenger_base_vec`, a width-generic D=1 Poseidon1 duplex in the in-circuit challenger; the compact D=1 preprocessed layout of `poseidon-circuit-cols` for the width-24 / rate-12 shape; hiding-MMCS salt claiming on D=1 tables; periodic columns in `declares_interactions`; batch-phase PoW in the in-circuit FRI verifier; `CommonDataTargets::preprocessed_commitment`. (Its first version added the same table for Poseidon2.) |
| `0002-pin-plonky3-0.9.0-rc.2.patch` | exact `=0.9.0-rc.2` pins of every Plonky3 dependency (workspace rule) |
| `0003-custom-config-verifier-keys-and-w24-artifacts.patch` | `recursion::artifact::custom`: canonical, bounded verifier-key and proof artifacts for the epoch circuit's configuration `KoalaBearD5W24Config<P>` (KoalaBear, quintic, width-24 FRI, not an upstream built-in suite; the permutation `P` is a type parameter, `W24Permutation`, and krado instantiates it with `π`, `kd_crypto::poseidon::Permutation24`), reusing upstream's V1 artifact wire format; registers the Poseidon1 table `KOALA_BEAR_D1_W24` in the artifact NPO table (tag `0x010c`, appended, existing tags unchanged) |
| `0004-count-batch-pow-witness.patch` | the counted FRI shape validation (`checked_flat_value_totals`) counts the batch-PoW witness target added by 0001 as a public value (it already was one in `get_values`); upstream fixtures updated from 29 to 30 public values (found by the upstream `p3-recursion --lib` shard) |
| `0005-randomizer-in-quotient-commitment.patch` | in-circuit and native-replay support for uni-STARK proofs whose randomization polynomial is in the quotient commitment (`plonky3/` patch 0002, `docs/benchmarks/single-commitment.md` §8): `NativeStarkLayout::with_random_in_quotient`, layout taken from the configuration in `verify_p3_uni_proof_circuit` / `plan_uni_native_layout*` / `replay_uni_stark_transcript` / claim collection / transcript seed, `StarkLayoutPolicy::random_in_quotient`; `[patch.crates-io]` of the three crates to `../plonky3` (only for the recursion's own workspace; ours patches them in the root `Cargo.toml`); test `recursion/tests/randomizer_in_quotient.rs` |
| `0006-batch-stark-refuses-randomizer-in-quotient.patch` | review finding 2 (`docs/reviews/plonky3-single-commitment.md`): `p3-batch-stark` ignores the option, so every batch-STARK path (`plan_batch_native_layout`, `verify_batch_circuit`, `replay_batch_stark_transcript`) refuses a zero-knowledge configuration that sets it (`verifier::check_batch_randomization_layout`); test in `recursion/tests/randomizer_in_quotient.rs` |
| `0007-w24-capacity-inputs-h2.patch` | capacity inputs on the compact D=1 width-24 Poseidon1 table (rewritten for D191 step 2; first written for the Poseidon2 table), so that `H2(a, b)` (spec 01 §1.2, 20 witness lanes) is one row: a **sponge chain-start** row may take capacity lanes 12..20 from the witness bus (all eight; lanes 20..24 stay zero-pinned; no length tag). The row layout is unchanged: the witness indices go into the capacity-indexed input index columns, which upstream never reads, and the index column of lane 20 holds the `capacity_fed_sponge` flag; rows without capacity inputs keep their preprocessed values. AIR (`poseidon1-circuit-air`): 8 capacity sends with multiplicity `capacity_fed_sponge`; the zero pin of lanes 12..20 is gated by `new_start · (1 − merkle_path) − capacity_fed_sponge` (degree 3 unchanged). Executor / AIR extraction (the executor and builder are `circuit::ops::poseidon_perm`, shared by both Poseidon tables): bus reads and the flag; any other capacity feeding (lanes 20..24, a continuation row, a length tag, a partial set) is refused at preparation. Builder: unset capacity input lanes of such a row are zero-filled. Only `poseidon_d1_compact_capacity_input_lanes(1, 24, 12) = 8`; the upstream width-16 compact layout is untouched. Soundness: +8 LogUp fractions per permutation row (`docs/benchmarks/epoch-params.md`). |
| `0008-w24-capacity-inputs-review-fixes.patch` | follow-ups of the independent review of 0007 (`docs/reviews/patch-0007-h2.md`; no circuit, preprocessing or key change), on the Poseidon1 table since D191 step 2: the executor's capacity-input check reads the row with checked access (a short row is a layout error, L2); the Poseidon1 AIR extraction `extract_preprocessed_from_operations` returns `Poseidon1CapacityLayoutError` instead of `debug_assert`ing the compact D=1 capacity layout rules (in release builds too, L3; the prover's trace-extraction path maps it to "no instance", like its other refusals); the lines added by 0007 rustfmt-formatted (I2); the reviewer's adversarial tests as vendored unit tests (I1) |
| `0009-patch-poseidon1-air-in-workspace.patch` | D191 step 2: the recursion's own workspace (`[patch.crates-io]` of patch 0005) also resolves `p3-poseidon1-air` to the vendored copy (`plonky3/` patch 0009, dense full-round matrix), so the vendored tests of the Cauchy table run on it; `Cargo.lock` follows |
| `0010-lookup-pow-in-circuit.patch` | D192: the in-circuit batch-STARK verifier replays the proof of work before the LogUp challenges as `p3_batch_stark` does (upstream refused any `lookup_proof_of_work_bits() != 0`): `BatchProofTargets::lookup_pow_witness` (a public input after the lookup terminals, in `get_values`), and in `get_perm_challenges` a missing witness or one without lookups is an error, at zero difficulty the witness must be zero (an ALU row `w · w = 0`: the witness is a public input, and connecting it to the constant zero would create its witness slot twice), otherwise `check_pow_witness` (observe, sample the bits, assert zero; `DuplexChallenger::check_witness`); resource accounting counts it. The out-of-domain grind stays refused (unused). Not covered: the prepared-input contract (`recursion/src/prepared/input.rs`, `capture_input_shape`) does not bind whether a batch proof carries the witness; a proof that differs from the template there still fails closed (the verifier circuit's public-input count no longer matches, `PublicInputLengthMismatch`, and the native challenge replay of `generation.rs` rejects a missing witness with `InvalidPowWitness`); krado does not use the prepared batch path. |
| `0011-artifact-writer-geometric-growth.patch` | encoding speed only, the same bytes: the artifact `Writer` (`recursion/src/artifact/wire.rs`) reserved exactly the bytes of each write, i.e. reallocated its buffer on almost every 4-byte field. With an allocator that cannot grow a block in place (mimalloc with `MI_SECURE >= 3`, whose padding makes the usable size the requested size) every write copied the whole buffer, so encoding — and with it chain-proof verification, whose decoder re-encodes for canonicality — was quadratic in the proof size (chain verify ~50 s instead of ~0.1 s). The buffer now grows geometrically from 256 bytes, capped at the writer's limit (never reserving past it). Vendored unit test `writer_grows_geometrically_within_the_limit`; the pinned keys (`keys.rs`) and the canonical round trips (`decode.rs`, `p0003_keys_and_proofs_round_trip_and_reject_mutations`) show the bytes unchanged |

Publication-only patch 0012 corrects links to upstream documentation omitted from the vendor tree; it changes no executable code, proof, transcript or key.

Regression tests for every code hunk: `crates/kd-epoch/tests/patches.rs` (table in its header).

Reproduce the tree from upstream: `vendor/verify.sh` (clones the commit into a temporary
directory, applies the series, compares with `plonky3-recursion/`).

The vendored tree is exactly upstream plus these patches: a direct edit without a patch (the
`bc_op` → `kd_op` rename of `circuit/src/builder/compiler/lowerer/tests.rs` in d839b84) is a
`verify.sh` failure and was reverted.

Patches prepared but not yet applied go to `patches/pending/` (`verify.sh` checks that they
apply to the tree); there are none at present.

## `plonky3/` — patched Plonky3 0.9.0-rc.2 crates (single-commitment option)

The crates.io packages `p3-commit`, `p3-fri`, `p3-uni-stark` and (since D191 step 2)
`p3-poseidon1-air` of version 0.9.0-rc.2 (sha256 pinned
in `verify.sh`; MIT OR Apache-2.0, upstream commit `fe5e46d755b8a7d9069778361e21b33e5978b377`),
with `patches/plonky3/` applied in-tree. `plonky3/Cargo.toml` (a workspace with
`[patch.crates-io]` to the members) and `plonky3/Cargo.lock` are the project's own;
`plonky3/LICENSE-MIT` and `LICENSE-APACHE` are copies of the upstream repository's licence files
(the crates.io packages carry none). Our workspace
uses them through `[patch.crates-io]` in the root `Cargo.toml`, so every `p3-*` dependent (the
vendored recursion included) builds against these copies. With the option off the crates behave
exactly as upstream (same proof bytes; checked by the pinned epoch keys and the transaction
proof tests before the option was switched on).

| patch | content |
|---|---|
| `plonky3/0001-dev-dependencies-for-vendored-tests.patch` | restores the path-only dev-dependencies that `cargo publish` strips (as exact `=0.9.0-rc.2` registry versions), so the upstream tests of the three crates build in the vendored copy |
| `plonky3/0002-randomizer-in-quotient-commitment.patch` | opt-in `StarkConfig::with_randomizer_in_quotient_commitment`: the zero-knowledge randomization polynomial becomes the last matrix of the quotient commitment (one Merkle tree and one opening path per query fewer, −13 / −14 % proof size). `UnivariateStarkPcs::get_opt_randomization_poly_ldes` (p3-commit), its `HidingFriPcs` implementation (p3-fri), `RandomizationLayout` and the prover/verifier support (p3-uni-stark), tests. Argument: `docs/benchmarks/single-commitment.md`; review: `docs/reviews/plonky3-single-commitment.md` |
| `plonky3/0003-missing-randomization-ldes-error.patch` | review finding 1: a zero-knowledge PCS without randomization LDEs makes the merged-layout prover return `ProvingError::MissingRandomizationLdes` instead of panicking (`expect`); test `missing_randomization_ldes_are_a_proving_error` |
| `plonky3/0004-periodic-lde-table-by-period.patch` | prover speed only, the same field elements and proof bytes: the periodic LDE table (`TwoAdicPeriodicEvaluator::eval_on_lde_with_dft`, p3-fri) extends the columns in one DFT batch per distinct period at that period's own size (shift `lde_shift^(lde_len / (p × blowup))`) and fills the row-major table by modular indexing, in parallel, instead of padding every column to the longest period and extending each alone; the gather of that table into packed row groups (`quotient_values_inner`, p3-uni-stark) runs in parallel. On the transaction circuit (115 / 121 periodic columns, longest period = trace height) the table was a quarter of the single-threaded and up to half of the 16-thread proving time (`docs/benchmarks/prove-threads.md`). Test `grouped_lde_table_matches_padding_to_the_longest_period` (the upstream construction as reference) |
| `plonky3/0005-ood-point-in-verify-constraints.patch` | upstream #2447 (a740421411eb), its uni-stark hunk only: the public helper `verify_constraints` returns `VerificationError::OodPointInDomain` for `ζ` on the trace domain instead of dividing by zero (`verify` already checked it; signature unchanged). Upstream test `a_constraint_point_on_the_trace_domain_is_rejected` |
| `plonky3/0006-unsupported-pow-bits.patch` | upstream #2579 (36e331bd26e2), its p3-fri hunks: the PCS and FRI verifiers reject a batch / commit / query grinding difficulty the base field cannot sample (`2^b ≥ p` or `b ≥ 64`) with `FriError::UnsupportedPowBits` before any transcript work, instead of panicking in the challenger (bound from `Val::ORDER_U64`; no p3-challenger change). Upstream tests |
| `plonky3/0007-hiding-chunk-count-ood-pow-bits-key-width.patch` | upstream #2580 (2635a4865a2c), its p3-fri / p3-uni-stark items: `HidingFriPcs::get_quotient_ldes` checks the chunk count (`QuotientChunkCountMismatch`); the uni-STARK verifier rejects an unsamplable out-of-domain grinding difficulty (`UnsupportedOodPowBits`, same self-contained bound) and a verifier key whose preprocessed width differs from the AIR's (`PreprocessedVerifierKeyInconsistency`, unit variant kept). Upstream tests (the key-width one matching the unit variant) |
| `plonky3/0008-matrix-without-opening-points.patch` | upstream #2574 (20150a157668), its FRI item: `TwoAdicFriPcs::open` and `HidingFriPcs::open_with_preprocessing` refuse a matrix opened at no point (`FriProverError::MatrixWithoutOpeningPoints`) before any transcript work or mask consumption. Upstream tests |
| `plonky3/0009-poseidon1-air-dense-mds.patch` | D191 step 2, the crate `p3-poseidon1-air` (vendored for it, sha256 pinned in `verify.sh`): its full-round MDS layer (constraint evaluation and trace generation, `mds_dispatch`) multiplied widths 16 and 24 by the circulant Karatsuba convolution of the first column of `FullRoundConstants::dense_mds`, i.e. it assumed a circulant matrix; it now always multiplies by `dense_mds` (equal for circulant matrices). Needed by the Cauchy matrix of krado's `π`. Restores the path-only dev-dependencies (as `0001`) for the crate's tests. Test `dense_non_circulant_matrix_matches_textbook_permutation` (a width-24 Cauchy matrix: the trace equals a straight-line textbook evaluation, the AIR is satisfied; fails with the upstream dispatch) |

Tests (build server): `cd vendor/plonky3 && cargo test --release -p p3-commit -p p3-fri -p p3-uni-stark -p p3-poseidon1-air`.
Patches 0005–0008 change no transcript, proof byte or verifier key (review note
`docs/reviews/plonky3-post-rc2-review.md`; regression tests also in `crates/kd-circuit/tests/p3_fixes.rs`).
Reproduce the tree: `vendor/verify.sh` (downloads the packages, checks their sha256, applies the
series, compares).

The tree is a separate Cargo workspace (its own `Cargo.lock`, excluded from ours); our crates use
its packages as path dependencies, so they build with our lock file. `scripts/check.sh` formats
and lints only our workspace members; the vendored code keeps upstream formatting.

Upstream test shards on the patched tree (build server, ~1 h; results in
`docs/benchmarks/epoch-aggregation.md` §10):

```
cd vendor/plonky3-recursion
cargo test --release -p p3-recursion --features parallel --test fri_recursion
cargo test --release -p p3-recursion --features parallel --test prepared_recursion
cargo test --release -p p3-recursion --features parallel --test protocol_contracts
cargo test --release -p p3-recursion --features parallel --test randomizer_in_quotient
cargo test --release -p p3-recursion --features parallel --lib
cargo test --release -p p3-circuit
cargo test --release -p p3-circuit-prover --features parallel --lib
cargo test --release -p p3-poseidon1-circuit-air
cargo test --release -p p3-poseidon-circuit-cols
cd ../plonky3 && cargo test --release -p p3-poseidon1-air
```

Patches 0007 and 0008 add vendored unit tests to `p3-poseidon-circuit-cols`, `p3-poseidon1-circuit-air`
and `p3-circuit` (`capacity_inputs_only_on_the_width_24_shape`, `w24_d1_*`), run by the
`p3-circuit`, `p3-poseidon1-circuit-air` and `p3-poseidon-circuit-cols` commands above.
