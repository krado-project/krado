# Independent review: single commitment for quotient and randomizer (2026-10-21)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Scope: `vendor/plonky3/` (p3-commit, p3-fri, p3-uni-stark 0.9.0-rc.2), patch
`vendor/patches/plonky3/0002-randomizer-in-quotient-commitment.patch`, recursion patch
`vendor/patches/pending/0005-randomizer-in-quotient-commitment.patch`,
`docs/benchmarks/single-commitment.md`.

**Verdict: ADOPT** (no soundness, zero-knowledge or implementation doubt; the user's D44
condition is met).

Verified independently:
- Fiat–Shamir order identical in both layouts (R is absorbed right after the quotient root, before
  ζ, the FRI batching challenge and the queries); the layout is bound by the STARK shape pattern
  and the PCS domain separator, and the verifier takes it from the config only.
- All 9 matrices of the merged tree have the same height and degree bound; same 246 FRI functions;
  soundness calculator output byte-identical (128.53 / 128.56 bits).
- ZK: same polynomials, hidden openings, hiding budget and per-row salts.
- Vendored crates differ from crates.io only by patches 0001/0002; default-off proofs are
  byte-identical to unpatched Plonky3 (fixed seeds, 6 proofs).
- Adversarial tests (native and in-circuit with 0005): cross-layout proofs, transplanted
  randomizer, swapped matrices, 27 structural malformations × 2 layouts — all rejected, no panics.
- Size reduction reproduced: −13.39 % (2→2) / −14.09 % (8→2).

Non-blocking findings, to fix at integration:
1. Low — `p3-uni-stark/src/prover.rs` `expect` on missing randomization LDEs (prover only,
   unreachable with `HidingFriPcs`): return a PCS error.
2. Low — the option is reported for batch-STARK configs although `p3-batch-stark` ignores it:
   reject or document on the batch path.
3. Info — merged layout with a preprocessed trace is untested (the tx circuit has none).
4. Info — in-circuit rejections of tampered proofs happen early (transcript conflict).
5. Integration: 0005 must land together with the config switch; leaf and epoch keys regenerated.
