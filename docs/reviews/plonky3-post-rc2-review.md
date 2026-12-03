# Plonky3 fixes after 0.9.0-rc.2: reachability and backports (2026-11-16)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Plonky3 merged several verifier and prover fixes after the 0.9.0-rc.2 release that krado pins
(D47). An analysis (branch `build/p3-fixes`, historical-commit-026) checked whether any of them can be reached
with krado's parameters. It wrote one demonstration test per fix that fails on the rc.2 crates
(`crates/kd-circuit/tests/p3_fixes.rs`).

**Verdict: none is reachable with the consensus parameters.** The reasons:

- every Merkle commitment has cap height 0;
- the provers compute their own quotient chunk counts;
- grinding difficulties are constants of at most 20 bits;
- every committed matrix is opened at `ζ`;
- the transaction `degree_bits` are pinned, and the epoch keys are pinned by hash;
- the node already catches verifier panics with `catch_unwind`.

The cheap fixes in the three vendored crates (`p3-commit`, `p3-fri`, `p3-uni-stark`) were
backported anyway, as defence in depth. The two fixes in crates krado does not vendor are held
by guards instead.

| upstream | fix | reachable with krado's parameters | impact if it were reachable | disposition | test |
|---|---|---|---|---|---|
| #2447 (a740421) | `verify_constraints` rejects `ζ` on the trace domain (`OodPointInDomain`) | no. `verify` checks `ζ` before calling the helper (`prepare_opening_claims`), and neither krado nor the vendored recursion calls the helper directly. | division by zero in the selectors, i.e. a panic | backported, patch 0005 (only this hunk; the helper keeps its signature) | vendored `a_constraint_point_on_the_trace_domain_is_rejected` |
| #2579 (36e331b) | PCS and FRI verifiers reject a grinding difficulty the field cannot sample (`2^b ≥ p`) with `FriError::UnsupportedPowBits` | no. The difficulties are constants of at most 20 bits (tx: query 20; epoch: 20 / 8 / 4). | verifier panic in the challenger's bit sampler | backported, patch 0006 (self-contained bound via `Val::ORDER_U64`; no p3-challenger change) | `fri_verifier_rejects_unsamplable_grinding_without_panicking`; vendored `a_batch_difficulty_past_the_field_order_is_rejected`, `rejects_a_{query,commit}_difficulty_past_the_field_order`, `pow_bits_bound_is_the_field_order` |
| #2580 (2635a48) | hiding quotient LDEs check the chunk count (`QuotientChunkCountMismatch`) | no. The uni-STARK prover passes its own count. | prover side only: fewer chunks leave the zero-knowledge masks uncancelled (an invalid proof), more chunks panic | backported, patch 0007 | `hiding_quotient_ldes_check_the_chunk_count`; vendored `quotient_ldes_reject_a_chunk_count_other_than_the_evaluation_count` |
| #2580 | uni-STARK verifier rejects an out-of-domain grinding difficulty the field cannot sample (`UnsupportedOodPowBits`) | no. The transaction `ood_pow_bits` is 0. | verifier panic | backported, patch 0007 (same self-contained bound) | vendored `ood_pow_difficulty_past_the_field_order_is_rejected` |
| #2580 | uni-STARK verifier takes the preprocessed width from the AIR and rejects a key of another width | no. The transaction AIR has no preprocessed trace, and epoch keys are pinned. | a narrower key made the AIR's preprocessed reads panic | backported, patch 0007 (the error variant keeps its unit shape) | vendored `test_verifier_key_narrower_than_the_air_is_rejected` |
| #2574 (20150a1) | the FRI and hiding FRI provers refuse a matrix opened at no point (`FriProverError::MatrixWithoutOpeningPoints`) | no. Every matrix is opened at `ζ`. | prover side only: an unverifiable proof (the verifier already rejects it), and the hiding prover burns the single-use masks | backported, patch 0008 | `hiding_open_refuses_a_matrix_without_points`; vendored `open_rejects_a_matrix_without_opening_points` (both PCSs) |
| #2471 (e50cdc0) | capped Merkle commitments bind every matrix: a matrix injected above the cap was unbound | no. Cap height is 0 everywhere, so nothing is injected above the cap. | soundness: an unbound row of a short matrix | **not backported**: it needs a vendored p3-merkle-tree. Held by guards: compile-time `ProofParams::V1.cap_height == 0` and `ParamSet::{V1,TEST}.tx.cap_height == 0`; the tests `transaction_commitments_have_cap_height_zero` (tx MMCSs, and single-root trace / quotient / FRI-layer commitments in real 2→2 and 8→2 proofs) and `kd-epoch/tests/merkle_cap.rs` (node MMCS, FRI MMCS of V1 / TEST, the recursion's `HashProfile` default). A cap height above 0 would need both the native p3-merkle-tree and the vendored recursion's in-circuit Merkle verifier (`vendor/plonky3-recursion/recursion/src/pcs/mmcs.rs`) fixed. | `capped_commitment_binds_a_short_matrix` (stays `#[ignore]`d) |
| #2438 (1215646) | `HidingFriPcs` requires hiding (salted) MMCSs at the type level | no. The transaction PCS is built only from `MerkleTreeHidingMmcs` with 5 salt elements. | zero knowledge: a plain tree would not hide unopened rows | **not backported**: it is an API change across p3-commit, p3-merkle-tree and p3-fri. Held by compile-time assertions in `p3_fixes.rs`: the `Pcs` type is `HidingFriPcs` over salted trees for both the input and the FRI MMCS, and `SALT_ELEMS > 0`. | compile-time |

## No consensus change

The patches change no transcript, no proof format, no verifier key and no consensus constant.

- They add checks that only fire on inputs the consensus code never produces. These are configurations the field cannot sample, chunk counts the prover does not pass, matrices without points, and keys of the wrong width.
- They add new error variants.
- They add the vendored upstream tests.

The pinned epoch verifier keys (`crates/kd-epoch/tests/keys.rs`) and the transaction and epoch test vectors pass unchanged. No pinned file is regenerated in the change.

The `vendor/plonky3/` part of `vendor/verify.sh` reproduces the tree from the crates.io packages and the series 0001–0008.

The three p3-fri / p3-uni-stark demonstrations were re-run with each backport removed. Without its patch, each one fails as it did on rc.2.

## Upgrade note

When Plonky3 is upgraded to 0.9.0 final (open item C10), patches 0005–0008 drop out, because they are upstream commits. #2471 and #2438 then arrive with the upgrade. The recursion's `pcs/mmcs.rs` still has to be checked before any cap height above 0 is used.
