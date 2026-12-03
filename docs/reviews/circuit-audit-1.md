# Circuit soundness audit 1 (transaction AIR, 2→2 and 8→2)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Independent adversarial review of `crates/kd-circuit` (AIR, trace, layout, proof-system
configuration), 2026-10-21. Method: manual constraint review, targeted trace tampering, and
mutation testing (each constraint line of `air.rs` and each register carry disabled in turn,
58 mutants).

**Result:** no soundness bug found in the AIR or in the proof-system setup; no accepting proof
of a false statement could be constructed.

## Findings and disposition

| # | severity | finding | disposition |
|---|---|---|---|
| 1 | medium (assurance) | Negative tests remove a whole constraint group, so most individual constraints are never tested: 40 of 58 mutants survive the suite, including Poseidon2 rounds, the balance equation, ACC, limb binding, commitment/nullifier wiring, Merkle chaining and register carries. `c11_balance_off_by_one` is caught by carry booleanity, not by the balance equation. | **Fixed:** `TxAir::without_constraint(idx)` test hook; 828 / 876 targeted tampers make every one of the 693 / 741 constraints the unique catcher of some tamper (coverage test fails on any uncovered index); single-cell census matches the documented free cells; negative tests assert the exact violated constraint and that the verifier rejects a proof against the AIR without it. Mutation score 18/58 → 60/60 (`crates/kd-circuit/scripts/mutate.py`). |
| 2 | info (docs) | The in-proof MMCS compression `first12(π(a‖b))` (no feed-forward) has trivial free-start collisions; tree binding still holds (zero-IV sponge leaves, ideal-permutation argument), but `circuit-params.md` §3 cites collision resistance of the compression. | **Fixed** in `circuit-params.md` §3 (binding of the whole tree with π as an ideal permutation, Plonky3 `PseudoCompressionFunction` argument; heuristic transfer of BCS16, stated as such). Bound unchanged (hash term ≈ 184 bits, 128.53 / 128.56 proven bits). |
| 3 | info | Free cells: `A[23]` on phase-2 rows and padding-row cells other than `ACC`/`DM` are unconstrained and unread. | Harmless; documented in `layout.rs` and `circuit-params.md` §1.3. |

## Verified correct

Poseidon2 over 5 rows (all cells fixed except finding 3), Hs sponge length / domain / zero
capacity on every first chunk and full chaining, register lifetimes (sk, nk, pd, rho,
rho_out), Merkle path (padding, feed-forward, boolean position bits, root check gated by the
dummy flag, dummy ⇒ value 0), balance (16-bit limbs, bound fee limbs, 5-bit carries, no
wrap-around below p), public inputs (root, nf, cm_out, fee constrained; every public value
absorbed before the first challenge), proof system (quintic challenges, hiding PCS, 132
queries, 20-bit grinding, verifier-derived FRI schedule, final-polynomial length, pinned
`degree_bits`, verifier-side periodic selectors, canonical decoding), constraint counts
693 / 741 and degree 4.
