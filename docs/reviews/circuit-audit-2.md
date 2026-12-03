# Circuit soundness audit 2 (transaction AIR after D64 and the single commitment)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Independent adversarial review of `crates/kd-circuit` (AIR, trace, layout, proof-system
configuration, proof decoding) after D64 (rate-12 protocol sponge `H(ds, x)`) and the merged
quotient/randomizer commitment (D44, `plonky3-single-commitment.md`), 2026-10-21. Method:
cell-by-cell comparison of every hash input of the AIR with spec 01 §1.2, manual constraint
review, targeted trace tampering, constraint mutation (`scripts/mutate.py`) and, new in this
audit, selector mutation (`scripts/layout_mutate.py`).

**Result:** no soundness bug in the AIR, the layout or the proof-system setup; no accepting
proof of a false statement could be constructed. One test blind spot (finding 1, and its
generalisation to the other selectors, finding 3) and one misleading test comment (finding 2),
all fixed in the tests; no constraint or selector changed.

## Verified correct

- **Every `H` use of the transaction circuit** matches spec 01 §1.2 cell by cell: the first
  chunk is `[ds, len(x), x[0..10] | 0^12]` with `(len, ds)` = (8, DS_NK), (8, DS_AK),
  (17, DS_OK), (12, DS_PD), (16, DS_NF), (28, DS_CM), (9, DS_RHO) (`Sponge` group: domain,
  length, zero capacity on every first chunk; zero rate padding after the 8-element `sk` and
  after `nf0 ‖ [j]`); later chunks overwrite `S[0..r]` and keep `S[r..24]` of the previous
  output (`ok`: `nk[1..8]`; `pd`: `d[2..4]`; `nf`: `rho[2..8]`; `cm`: `v[2..4] ‖ rho ‖
  rcm[0..2]`, then `rcm[2..8]`); the owner-type element is constrained to 0; the outputs are
  the first 8 (digest) or 10 (wide) elements.
- **`H2` path**: `first10(π(a ‖ b ‖ 0^4) + a)` (feed-forward of the left child held in
  `R[0..10]`, zero padding `S[20..24]`), the node placed left or right by a boolean position
  bit, leaf = input commitment, root compared with the public root unless dummy, `dummy ⇒
  v = 0`.
- **Balance**: 16-bit limbs (64 boolean cells per range-check row), fee limbs bound to the
  public fee, `ACC` starts at 0 and adds `±V` only on range-check rows, carries `c + 16` as
  5 bits so `Σ in − Σ out − fee = 0` holds over the integers (no wrap-around below `p`).
- **Public inputs**: root, every `nf[i]`, both `cm_out[j]` and the fee are constrained; RHO
  absorbs the public `nf[0]`; `pool_id` and `txid` are in no constraint but, like every public
  value, observed before the first challenge.
- **Poseidon2 over five rows**: every cell of a permutation is fixed by its input except
  `A[23]` of phase 2 (unused, documented); the decomposition reproduces
  `kd_crypto::poseidon::permute`.
- **Proof system** (`ProofParams::V1`, single commitment): two commitments (trace, quotient
  with the randomizer as last matrix), a separate or grafted randomization commitment is
  rejected, quintic challenges, hiding PCS, 132 queries, 20-bit grinding, verifier-derived FRI
  schedule and final-polynomial length, `degree_bits` pinned to the shape, verifier-side
  periodic selectors, 128.53 / 128.56 proven bits unchanged.
- **Decoding robustness**: bounded input length, no trailing bytes, canonical re-encoding
  check; truncated, extended, random and mutated proofs are rejected without a panic.
- Constraint counts 699 / 747, degree 4; register lifetimes as documented in `layout.rs`.

## Findings and disposition

| # | severity | finding | disposition |
|---|---|---|---|
| 1 | medium (assurance) | The register-carry selectors (`carry_a`, `carry_b`, `CarryV`, `CarryDm` in `layout::periodic_columns`, plus `CarryFf`) can lose a single transition with no test failing: 8 of 10 one-transition gap mutants survived the whole `kd-circuit --lib` suite (killed: the feed-forward gap at Merkle phase 3→4, the `pd` gap in NF2). Survivors: `nk` gap PD2.3→PD2.4 and in PD1 (double spend), `rho` gap in NF2 and in input CM1 (double spend), `rho_out` gap in OCM1, `V` gap at input M5.4 (inflation), `DM` gap, `sk` gap NK.2→NK.3. The single-cell census cannot see such gaps (a changed cell is still read by its other neighbour), and the coverage tampers jump each register at one place only. The layout itself is correct. | **Fixed (tests only)**, see below. |
| 2 | info | `tests.rs` `malformed_proofs_never_panic` ended with a comment announcing a non-canonical `degree_bits` varint test, but only re-decoded the honest proof. | **Fixed:** the test now re-encodes `degree_bits` in the three-byte varint form `[251, u16 LE]` (which bincode 1 accepts), and asserts `CodecError::NonCanonical` from the decoder and rejection by the verifier. |
| 3 | medium (assurance; found while fixing 1) | The same blind spot for the one-row selectors: the coverage tampers act on the dummy input and output 1 only, and on Merkle levels 0, 3, 4 and 6 only, so a selector entry lost in another segment (e.g. `Root`, `ChainAk`, `First` of a real input) or at another Merkle level (`ChainNode`, `MerkleIn` of level 5, in every input) was caught by no test. | **Fixed (tests only):** `segment_uniformity` (every segment constrained like every other one of its kind) and per-level Merkle tampers; killed by the `one` and `all` stages of `layout_mutate.py` (the per-level `ChainNode` / `MerkleIn` mutants by `coverage_*`). |

### Fix of finding 1

- `tests::coverage::lifetime_suffix_census`: for every register lifetime of every segment of
  both shapes (`sk`, `nk`, `pd`, `rho`, the 32 feed-forward lifetimes, `V`, `DM` per input;
  `rho_out`, `V` per output — written down from the documentation, independently of
  `periodic_columns`), every row `r` after its first and every cell `k`, the register is
  shifted by `e_k` from `r` to the end of the lifetime. Carries inside the shifted suffix
  compare two shifted cells and no carry leaves the lifetime, so only the carry on `(r − 1, r)`
  links the two halves; the test requires that window to violate exactly the carry of cell
  `k` (5 830 jumps for 2→2, 22 600 for 8→2).
- `tests::coverage::segment_uniformity`: on random traces the set of nonzero constraints per
  row (= the selectors that are on) must be the same at every offset of every input segment,
  and of both output segments, up to the per-segment `nf[i]` / `cm_out[j]` bindings. A
  selector entry lost or added in one segment fails it, so the coverage tampers (which use the
  dummy input and output 1) hold for every segment.
- Coverage tampers extended: input-side `V` jumps (`Tamper::VJumpIn`, after CM1.4: the
  commitment absorbs `v`, the range check and the balance see `v + e_k` — the inflation
  attack), from CM2.0, M6.0 and the range-check row; named test
  `negative::regs_input_value_register_jump` (proved, rejected by the verifier, both shapes);
  every Merkle level now has its own feed-forward start, node placement by both bits, H2
  padding and position-bit tampers (previously levels 0, 3, 4 and 6 only).
- `crates/kd-circuit/scripts/layout_mutate.py` (cleaned-up audit script): a test-only hook
  edits the periodic selector columns of a scratch copy; stages `audit` (the ten mutants
  above, plus `--source` for the original source edits), `one` (every nonzero selector entry
  cleared in one segment), `all` (every entry offset cleared in all segments of its kind) and
  `extend` (every carry run extended by one transition). Result
  (`docs/benchmarks/circuit-raw/audit2-layout-mutate.log`): **3 944 / 3 944 killed** (audit
  10/10, one 2 903/2 903, all 987/987, extend 44/44); the ten source edits of the audit,
  recompiled, 10/10 killed (all by `lifetime_suffix_census`; before the fix 2/10). Constraint
  mutation (`mutate.py`, `circuit-raw/audit2-mutate.log`) still kills 60/60.

**The `DM` gap.** It is benign even without the new test: `dummy ⇒ v = 0` holds on every row
and `V` is carried over the whole input segment, so a segment whose flag is 1 on any row has
`v = 0` everywhere, including the range-check row that feeds the balance; such an input
contributes nothing to the balance whatever the root check does. A flag that is 1 on the
Merkle root row and 0 elsewhere is the same as a dummy input. The census kills the mutant
anyway.
