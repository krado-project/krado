# Independent review: vendored patch 0007 (H2 capacity-half inputs) — 2026-10-21

Internal technical review, not an external audit. Cited external sources retain their own attribution.

**Verdict: ADOPT** — no soundness problem.

Verified: bus balance of the 8 new sends (same direction/width as the rate sends; executor
registers matching reads; identical column layout in executor and extraction); the flag only
relaxes the zero pin of a chain start (never capacity chaining, rate/Merkle chaining or the half
selector; a misplaced flag only over-constrains); preprocessing fixed by the pinned key (the
prover never reads the trace's `in_ctl`; existing relations have flag 0, leaf keys unchanged);
constraint degree 3 and all `(new_start, merkle, flag)` cases; LogUp numbers recomputed by hand
and with `soundness.sh` (byte-identical: leaves 129.55, inner/chain 128.23 at 165 queries);
`vendor/verify.sh` reproduces both trees; W16 path unchanged; vendored and kd-epoch tests pass;
reviewer's adversarial tests (executor partial sets, flag on wrong rows, trace injection, grafted
flags in full proofs) all rejected as expected.

Findings and disposition:

| # | finding | disposition |
|---|---|---|
| L1 | no decision-log entry for a consensus-critical change | fixed: D100 (spec/README.md) |
| L2 | `executor.rs` `compact_sponge_capacity_fed` slices `inputs[rate_ext..width_ext]` (panics on a short row; trusted circuit, no impact) | fixed (patch 0008): `get()` + `NonPrimitiveOpLayoutMismatch`; test `w24_d1_short_sponge_rows_are_a_layout_error` |
| L3 | layout rules are `debug_assert`s in AIR extraction (safe: preparation refuses first; misplaced flag only over-constrains) | fixed (patch 0008): `extract_preprocessed_from_operations{,_with_role}` return `Poseidon2CapacityLayoutError` in every build; test `w24_d1_extraction_refuses_unrepresentable_capacity_layouts` |
| I1 | repository tests lack executor partial sets, wrong-row flags, trace injection | fixed: adopted as `w24_d1_capacity_input_layouts_are_refused` (executor, patch 0008), `w24_d1_capacity_flag_never_relaxes_continuations` and `w24_d1_hand_set_flag_column_never_accepts_tampered_continuation` (AIR, patch 0008; the flag on a continuation is now set by hand, the extraction refuses it), `p0007_tampered_capacity_layouts_are_rejected` (`crates/kd-epoch/tests/patches.rs`) |
| I2 | one patched call not rustfmt-formatted | fixed (patch 0008) |
