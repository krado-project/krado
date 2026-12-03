# Independent review of the hardware-wallet signature slot (Q18)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Internal adversarial review of open item Q18 (spec 08 §8.6): the authorization-signature
instantiation of D152 and the signature slot of the transaction AIR (D151, D153), plus the
signer rules of D156/D157 that the slot's security argument relies on. Reviewed on `main` at
historical-commit-034, 2026-11-14, by an agent that took no part in writing the slot. The aim was to find
soundness bugs, not to confirm that the slot works.

**Result.** No soundness bug in the AIR or the scheme. The reviewer derived what a satisfying
trace implies, comparing every slot hash input with 01 §1.2 cell by cell, and found that it
implies a valid signature (`authsig::verify`) on the statement's `txid` under the auth root
that the type-1 inputs absorb. The derivation is in Q1 and Q2 below. No tampered trace or
proof against the real AIR was accepted. There are three findings and some notes:

- **Finding 1 (medium, assurance; demonstrated).** The tests protect every constraint
  expression, but not every row the expression must act on.
  - **Scale.** 1 080 of 2 065 minimal selector-entry mutants survive every test. They cover the
    slot regions, plus every input-segment offset with the edit applied to all inputs at once.
    360 of the survivors would let a note be spent without its key.
  - **Demonstrations.** Two such one-entry mutants were turned into STARK proofs that verify
    against the mutated AIR and spend a type-1 note with no signature of its key: a lost `AR`
    carry, and a lost `PathIn` on a pass level.
  - **What the tests notice.** Under the second mutant, and under a lost copy gap that frees the
    owner key of every input, all 63 `kd-circuit` tests pass. The only alarms are a transcript
    pin (only when the periodic-column count changes) and, argued from the code, the epoch key
    pins. They detect change, not unsoundness, and are re-pinned with every layout change.
  - **Status.** This is a regression risk, not a live bug. The live layout passes a new
    lifetime-suffix census of every slot register and of `AR`.
- **Finding 2 (medium, wallet protocol D157; demonstrated by an existing test).** The signer
  checks the change output's `pd`, `v` and `cm`. It does not check the self-channel fields
  (`tag`, `enc_v`, `rcm` derived from `self_a` and the counter). A compromised prover can
  therefore make the change unrecoverable without stealing it.
- **Finding 3 (low, spec 07 §7.13; argued).** The restore-floor argument assumes at most one
  signature per self-channel counter. The rule "re-signing the same `txid` uses a new leaf"
  breaks that assumption unless the prover never asks twice.

The answers to the five questions of the brief, in short:

1. **Does the AIR enforce what the spec says?** Yes: every item of constraints 12–15 and of the
   type-flag mux, cell by cell (Q1).
2. **Can a prover without the key produce an accepted proof?** Not against the real AIR. Every
   attempt in the brief fails on a named constraint (Q2).
3. **Type 1 with only `nsk`, or type 0 / type 1 confusion?** No: `t` and `A` are absorbed into
   `ok` (Q3).
4. **Is the instantiation sound?** Yes: domain separation, the 144-bit encoding and the `w = 2`
   checksum hold; there are notes for the external audit (Q4, R2, R3).
5. **Does the coverage census prove what it claims?** Only partly. It proves that no constraint
   is redundant and that the free cells are free. It does not prove that the selectors cover
   every row they must (Q5, finding 1).

## Scope

- **Spec:**
  - 01 §1.2 "Authorization signature";
  - 02 §2.2 (owner types), §2.3, §2.8;
  - 04 §4.1 and §4.2 constraints 1–2 and 12–15, §4.3;
  - 07 §7.13–7.14;
  - 08 Q18;
  - D151–D157, D172.
- **Design:** `docs/design/hw-wallets-multisig.md` §11–12.
- **Code:**
  - `kd-crypto/src/authsig.rs`;
  - `kd-circuit`: `air.rs` (the type-flag mux in group C2, `eval_slot`), `layout.rs` (`slot`,
    `logical_columns`, `regions`, `Factored`), `config.rs`, `trace.rs`, `trace/generate.rs`
    (`slot_trace`), `witness.rs`, `stark.rs` (the dummy seed, `degree_bits`);
  - tests `tests/coverage.rs` and `tests/hwslot.rs`;
  - for 07 §7.13–7.14: `kd-wallet/src/signer.rs` and the signing flow of `kd-wallet/src/build.rs`.
- **Reference:** `refimpl/independent/check_authsig_vectors.py`.
- **Not reviewed:**
  - Plonky3 and the recursion internals;
  - the in-circuit verification of the slot AIR by the epoch leaf relations (D155);
  - generic Poseidon2 security;
  - FRI parameters (unchanged apart from the final polynomial, D153).

## Method

1. **Reading.** A cell-by-cell comparison of every hash input of the slot with 01 §1.2. A
   transcription of every slot constraint and of every logical selector in `logical_columns`.
   From these, a derivation of what a satisfying trace implies (Q1, Q2).
2. **Python models** (`python3 -I`, scratch):
   - every decomposition `μ_e = q_e·2^24 + r_e mod p`;
   - an exhaustive check, for `n ≤ 14` message bits, that the `w = 2` checksum (number of zero
     bits) admits no dominating forgery;
   - the coverage probability of a forger who holds two signatures of one leaf.
3. **Server experiments.** A scratch copy of historical-commit-034 in
   `private benchmark working directory (path omitted)`. The experiment code is appended to
   `tests/coverage.rs` there, with a constructor `TxAir::with_logical` and
   `Factored::from_logical`. It is not committed: it is test scaffolding, not a fix.
   - **Baseline:** `tests::hwslot`, `coverage_2_to_2`, `single_cell_census` on the unmodified
     AIR.
   - **Slot lifetime-suffix census** (`q18_slot_suffix_census`, new). The live transitions of
     every slot register are written down from the slot's documented semantics, independently
     of `logical_columns`: `Q`, the `MU` shift register up to each element's load, `REM`,
     `CSUM`, `KC`, `PEND`, `ACCW`, the path registers per level, and `AR` up to the last
     input's AK.4. For each, a jump of the register from row `r` on must violate a constraint
     on the window `(r − 1, r)`.
   - **Selector mutation oracle** (`q18_mutation_oracle`, new).
     - **Mutants.** Every nonzero entry of every logical selector in the six slot regions is
       cleared, one pattern entry of one region at a time. Separately, every segment offset of
       every selector is cleared in all input regions at once. Both kinds keep the
       factorisation valid, and they are the smallest mutants that can reach the verifier.
     - **What kills a mutant.** The mutant is killed if the honest trace breaks, or if any
       coverage tamper (exact violation set) or the `hwslot` trace tampers change their
       verdict. It is also killed if the single-cell census or the input lifetime-suffix
       census changes. Segment uniformity cannot kill an all-inputs mutant.
     - **Survivors** are selector entries that no test depends on. Six representative
       survivors were rerun as source-level mutants (`KD_Q18_ZERO`, the same selector edit in
       prover and verifier) under the full `kd-circuit --lib` suite.
   - **Demonstrations** (`q18_demo_ar_gap`, `q18_demo_pathin_gap`). Two surviving mutants are
     turned into proofs that the mutated verifier accepts and the real verifier rejects.

## Q1: what the AIR enforces, item by item

### How the permutations and registers are checked

- **Permutations.** Every permutation of the slot (MSG, 152 STEP, 76 ABS, 20 XNODE, AUTH, idle)
  lies under the global period-16 phase columns. The round constraints therefore hold in every
  permutation of every block. As elsewhere, the only free cell is `A[23]` of phase-2 rows.
- **Selectors.** `Factored::new` panics unless the factorisation reproduces every logical
  selector on every row (`layout.rs`, `from_logical` in the scratch copy). The AIR therefore
  enforces exactly `logical_columns`, and this review checked those.

### 1. The digest `μ` from `(ρ, txid)`

- **MSG.0, row 0** (`air.rs` 601–611): `S = [SDsV = 40, Q, ρ, txid, 0^7]`.
  - `ρ = S[2..6]` is free, as a randomizer must be.
  - `S[6..17]` equal the 11 public values `pv::txid`.
- **MSG.4.** `MU ← A[0..6]`, carried to the QB row 15.
- This is `μ = first6(π([DS_SIGMSG, q, ρ, pack_fixed(txid), 0^7]))` of 01 §1.2.

### 2. The bound `q_e ≤ 126` and the decomposition

- **Where.** The QB row (row 15, the head's gap) is not a copy row, so its `S ‖ A` cells are
  free for bits. For each element `e`:
  - seven boolean cells `b_{e,j}` give `q_e = Σ b_{e,j}·2^j`;
  - `(q_e − 127)·inv_e = 1`;
  - `MU_e(16) = μ_e − 2^24·q_e`.
- **The remainder is exactly 24 bits.** The remainder is then peeled into exactly 24 booleans:
  - LoadMu reads `MU[0]` at `j = 0`, and ContRem covers `j = 1 … 23`;
  - `rem = β + 2·rem'` while RemNext is set, and `rem = β` at `j = 23`.

  So `r_e = Σ_{j<24} β_j·2^j < 2^24` as an integer.
- **Uniqueness.** Since `q_e·2^24 + r_e ≤ 126·2^24 + 2^24 − 1 = p − 2`, the field equation is
  the integer equation and the decomposition is unique.
- **What the `≠ 127` constraint closes** (Python model). Without it, every `μ_e < 2^24 − 1`
  would have a second decomposition `(127, μ_e + 1)`: a malicious prover would get a second bit
  string for about one element in 128.
- **The rejected value.** Only `μ_e = p − 1 = 127·2^24` has `q_e = 127`. That gives the
  rejection probability `6/p` per attempt, as 01 §1.2 states.
- **Uniformity.** Given `q_e ≠ 127`, `r_e` is exactly uniform: 127 full copies of `[0, 2^24)`.

### 3. The checksum

- **Counting.** `CSUM = 0` on row 16 (QB). CsUpd on the 144 message step rows sets
  `CSUM' = CSUM + 1 − β`. CarryCs carries `CSUM` on all other rows up to the checksum load at
  row `step_row(144) + 4 = 1172`.
- **Peeling.** LoadCs peels `CSUM` into `β_144 … β_151` exactly like a remainder.
- **Result.** `Σ_{j<8} β_{144+j}·2^j` is the number of zero bits among `β_0 … β_143`. That
  number is at most 144, below 256, so the field equation is the integer equation.

### 4. The 152 chains and their step counts

- **One step per chain.** Chain `k` has one STEP permutation with `S = [41, KC, x, 0^14]`.
- **The chain index.** `KC = 0` on row 16. StepOut increments it, and KC is carried on every
  other chain row, so `KC = k`.
- **The chain bit.** `β_k` lives in one cell, `BETA` on the step's phase-4 row. It is boolean,
  and the same cell is used by:
  - the remainder peeling;
  - the checksum update;
  - the chain-end gate: `(1 − β)·(PEND − out)` for even `k`, and
    `(1 − β)·(ABS.0 S[16..24] − out)` for odd `k`.
- **Why "fewer steps" is excluded.** With `w = 2` every chain has one step. "Fewer steps" means
  revealing an end where the digest bit is 0. The shared cell excludes this: the bit the gate
  sees is the bit the digest gives.
- **`β = 1`.** The end is a free cell (`PEND`, or ABS.0's `S[16..24]`). That cell is the
  signature value `σ_k` itself, so leaving it free is the correct encoding.

### 5. The leaf compression

- `ACCW = [42, 0^7]` on row 16.
- `ABS(t).0 = [ACCW, PEND, end_{2t+1}]`: all 24 cells are fixed.
- ABS.4: `ACCW' = out[0..8] + ACCW`.
- ACCW is carried on every chain row except where it is written.
- That makes 76 chained compressions over the pairs `(2t, 2t+1)` in order, which is
  `leaf(e_0 … e_151)` of 01 §1.2.

### 6. The XMSS path, `h ≤ 20` and the bits of `q`

- **Constraints.**
  - **PathLeaf** (row 1231, the last chain gap, a copy row) places the leaf left or right of
    level 0 by level 0's bit.
  - **PATH(l).0** is `[43, l, left, right, 0^6]`, with `LEFT = S[2..10]`. `BITP` and `PASS`
    are boolean, and `PASS·BITP = 0`.
  - **PathInit:** `QACC = NPASS = 0`.
  - **PathOut**, for `l < 19`:
    - a non-pass level puts its output on the side of `bit_{l+1}`;
    - a pass level forwards `LEFT`;
    - `QACC' = QACC + 2^l·bit_l` and `NPASS' = NPASS + pass_l`;
    - `pass_l ⇒ pass_{l+1}`.
  - **PathRoot** (`l = 19`):
    - `AUTH.S[2..10] = out + pass·(LEFT − out)`;
    - `AUTH.S[1] = 20 − NPASS − pass_19`;
    - `Q = QACC + 2^19·bit_19`.
  - **CarryPath** carries the flags and bits within a level and across the gaps before levels
    3, 6, …, 18.
- **Consequences.**
  - The pass levels are a suffix `l ≥ h` with `h = 20 − #pass ∈ [0, 20]`.
  - Bits are 0 on pass levels, so `q = Σ_{l<h} bit_l·2^l < 2^h`.
  - A real level hashes the current node on the side of its bit.
  - A pass level forwards the current node: its bit is 0, so the current node is `LEFT`.
  - The resulting `(root, h)` is exactly that of `authsig::verify`.
- **`q` is one register.** `Q` is carried from MSG.0 (row 0) to PathRoot (row 1337), so the
  digest's `q` is the path's leaf index.

### 7. Binding of `A` and `h` to the owner key and the FVK

- **AUTH.** `AUTH.0 = [44, h, root, 0^14]`. The AUTH.4 output goes into `AR` on row 1343.
- **The carry.** CarryAr carries `AR` from row 1343 through every input row.
- **The mux.** OK1 absorbs `X = ak + t·(AR − ak)`, where `t = OK1.S[2]` is boolean (Ok1In).
  The first chunk `[3, 17, t, X, nk_0, 0^12]` is fully fixed.
- **Consequence.** A type-1 input commits to `A(root, h)`, that is, to the root and to the
  height. The type-1 FVK carries `A` (D172). Using another `h` needs a second preimage of
  `A(·, ·)`.

### 8. The slot is used exactly by authorized inputs

- **Always on.** The slot always runs (D153), and only the `t = 1` branch of the mux reads its
  output.
- **Type 0 is unchanged.** For `t = 0`, `X = ak = H(DS_AK, R_a)` and `nk = H(DS_NK, R_a)` come
  from the same `R_a` (CarryA from NK.0 to AK.0), exactly as before the slot. `AR` enters no
  constraint of a type-0 input.
- **One account.** There is one `AR`, so a transaction has at most one auth root.

### 9. Binding of `txid` to the transaction

- **In the AIR.** MSG.0 reads the public `txid`.
- **In consensus.** The statement is assembled by consensus from the transaction
  (`kd-consensus/src/state.rs`: `txid: ids::txid(tx)`), and the transcript absorbs all public
  values before the first challenge (04 §4.1).
- **Coverage of `txid`.** `txid = SHA3-256("krado/v1/txid" ‖ serialize(Tx))` covers:
  - the kind byte (shape, first-contact flags, fee tier);
  - the anchor;
  - every nullifier;
  - every output field (`cm`, `tag`, `enc_v`, `ct`).

### 10. First and last rows, wrap-around, segment boundaries

- **Padding.** Padding blocks belong to no region, so every factored selector is 0 there. The
  last row is a padding gap: the global phase columns are 0 on gap rows and `ACC` uses
  `when_transition`. Nothing therefore wraps from the last row into row 0.
- **Row 0** is MSG.0. No slot constraint uses `is_first_row`.
- **Inside the slot:**
  - The QB row is not a copy row.
  - Chain gaps are copy rows into the next STEP.0, whose `S` is fixed except `x`.
  - Path gaps carry the path registers (copy rows as well).
- **Slot to input 0.** Row 1343 links the slot to input 0 by two relations only:
  - a copy gap, which hands over the gap's otherwise free `S` into NK.0, where it is fully
    constrained by NK.0's own header;
  - the `AR` carry.
- **The rest of `AR`.** `AR` stays live from row 1343 to the last input's AK.4. After that it
  is free, as documented.
- **`DM`.** `DM` is boolean on every row and `DM·V = 0` on every row. In the slot, `V` holds
  slot registers, so a prover must keep `DM = 0` there. That is harmless.
- **Degrees.** The highest-degree slot constraints are degree 4: the gated chain ends, the
  placements, the QB inverse and the gated booleans. This is within `MAX_DEGREE`.

### 11. Values the prover may choose

- **Free by design.** The prover may choose only:
  - the signature: `ρ`, `σ_k` (the step input, or the end cell when `β = 1`), the siblings;
  - the inputs of the head's idle permutations, which nothing reads;
  - the outputs of pass levels and of `β = 1` steps, which nothing reads;
  - `A[23]` of phase-2 rows.
- **Fixed as the spec requires:**
  - every domain constant, the chain index, the level and `h`;
  - the zero padding of every input;
  - `acc_0`;
  - the start values of `KC` and `CSUM`.

## Q2: can a prover without the signing key produce an accepted proof?

**Extraction.** Take any trace that satisfies the AIR and read off:

- `q = Q`;
- `h = 20 − #pass`;
- `ρ = MSG.0 S[2..6]`;
- for each chain, `σ_k` = the step input `x_k` if `β_k = 0`, else the end cell;
- `path_l` = the non-current side of level `l`, for `l < h`.

By Q1, `authsig::verify(AR, txid, (q, h, ρ, σ, path))` holds, and `AR` is the value every
type-1 input absorbs. With STARK knowledge soundness (A-Q3), a proof that spends a type-1
note therefore yields a valid signature on the statement's `txid` under the note's `A`. A
prover without the key needs a forgery of the scheme (Q4).

The attempts named in the brief:

| attempt | why it fails | where |
|---|---|---|
| a chain of fewer steps (`β = 1` where the digest bit is 0) | the bit cell is the one peeled from `r_e`; for `β = 0` the end is the step output | StepOut, Step1Out / Step2Out; `hwslot` "flipped bit", coverage "PEND k end", "odd end k" |
| `β` of 2, or a peeled value beyond 24 bits | booleanity; the last bit takes the rest | coverage "β = 2", "REM peeling" |
| checksum mismatch | `CSUM` is counted from the same `β` cells and peeled into the checksum bits | CsUpd, LoadCs; coverage "CSUM …" |
| `q_e = 127` (second decomposition) | `(q_e − 127)·inv = 1` | coverage "QB element e inverse" |
| leaf index outside `2^h` | bits are 0 on pass levels, and `q` is their weighted sum | coverage "pass-through level with bit 1", `hwslot` "index beyond the tree" |
| `h > 20` | `h = 20 − #pass` with `#pass ≥ 0` | — |
| an `h` other than the key's | `A` absorbs `h` (a second preimage of `A`) | coverage "pass flag 2", `hwslot` "height" |
| a digest for another leaf than the path's | `Q` is one register from MSG.0 to PathRoot | coverage "leaf index", "Q carry" |
| a mixed-up `A` | `AR` is the AUTH output, carried into every input | coverage "AR k auth output / carry"; `hwslot` "AR jump", "another key" |
| a digest reused across inputs | one digest per transaction, one `A` for all type-1 inputs (at most one authorized account per transaction, 07 §7.14); the `txid` contains every nullifier | — |
| a signature over another `txid` | MSG.0 reads the public `txid` | `hwslot` "signature on another txid" |
| a valid signature of a dummy key | the dummy's `A` is random; matching a note's `A` is a preimage of `A` | — |

**Demonstrated.** No tampered trace was accepted by the real AIR:

- the existing tampers;
- the slot suffix census of this review (Q5);
- the two demonstration traces of finding 1. The real AIR rejects them on exactly the `AR`
  carry and on exactly `PathIn`'s `LEFT` binding.

## Q3: type 1 without a signature, and type confusion

- **A type-1 note spent with `nsk` and no signature.** Its `ok` absorbs `t = 1` and `A`, and
  the only source of `A` is the slot's AUTH output. That needs a signature under `A` on this
  `txid` (Q2). The prover API refuses a type-1 input without a signature
  (`CircuitError::MissingSignature`), and the AIR refuses it regardless.
- **Type 0 as type 1.** The owner key absorbs `t` first: `H(DS_OK, [0] ‖ ak ‖ nk)` against
  `H(DS_OK, [1] ‖ A' ‖ nk')`. Using another type is a second preimage of `H`. In particular, an
  FVK holder of a type-0 account cannot set `t = 1` and supply a slot with `A' = ak`.
- **Type 1 as type 0.** Same argument. A type-1 prover holds `nsk` but not a `sk` with
  `H(DS_OK, [0] ‖ H(DS_AK, sk) ‖ H(DS_NK, sk)) = ok`. Its `ak = H(DS_AK, nsk)` is computed and
  unused, and spending it as type 0 gives another `ok`.
- **Two accounts.** The two derivations use distinct KDF labels (`"spend"` / `"auth-nsk"`), and
  the account index space is shared, so `nk` differs between a type-0 and a type-1 account of
  one index.
- **Dummy inputs.** A dummy input may carry either type flag. It creates no value (`v = 0`)
  and needs no Merkle path.

## Q4: the scheme instantiation

### Domain separation

- **Distinct constants.** Every slot hash is one permutation call with its own constant in
  `state[0]`: 40 for `μ`, 41 for `F`, 42 for the leaf IV, 43 for `N`, 44 for `A`. The
  signer-side derivations use 45.
- **Fixed lengths.** Every input has a fixed length and fixed zero padding.
- **`H` and `H2`.** `H` uses 1–31 in `state[0]` of its first permutation. Two gaps in the
  separation argument:
  - **Later chunks of `H`.** A later chunk of a multi-chunk `H` carries data in `state[0]`, and
    its `state[r..24]` is the previous permutation output.
  - **`H2`.** An `H2` input `[a(10), b(10), 0^4]` puts data in `state[0]` as well.

  Neither can coincide with a slot input except by matching six or more elements of a
  permutation output, or a zero sibling. `H2` and `A` differ in their feed-forward and output
  width. 01 §1.2's sentence "separated … from `H` (whose `state[0]` is another `ds`)" is
  therefore right in effect, but the argument should name these cases (note N1).
- **Signer derivations.** The chain start `s_k = [45, q, k, ss, 0^13]` and the randomizer
  `ρ = [45, q, 2^24 + n, ss, txid, 0^2]` are separated by `k < 152 ≤ 2^24`.

### The encoding of the 144 bits

- **Six elements.** `μ` is 6 elements. Each contributes its low 24 bits `r_e`, and the high 7
  bits `q_e` are unsigned. `r_e` is exactly uniform given `q_e ≠ 127` (Q1.2).
- **Signed bits.** The signed bits are those 144 bits, so two digests that differ only in
  `q_e` sign alike. That is the 144-bit security level D152 states, not a gap.
- **The `txid`.** `pack_fixed` (10 × 3 bytes + 2 bytes, all `< 2^24`) is injective.

### The checksum with `w = 2`

- **What a forger holds.** A signature on bits `β` reveals `s_k` for `β_k = 0` and `e_k` for
  `β_k = 1`. A forger can move a chain only forward: a bit can go from 0 to 1, by computing
  `F`.
- **Why one signature is not enough.**
  - A forgery on `β'` needs `β' ≥ β` position by position.
  - Raising `m ≥ 1` message bits lowers the zero count by `m`, so `c' = c − m < c`.
  - But `c'` must dominate `c` bit by bit, which implies `c' ≥ c`.
  - Hence `β' = β`: one message bit's raise cannot be offset elsewhere.
- **Exhaustive model.** An exhaustive Python check for 1–14 message bits confirms the
  argument.
- **The forgery cost** is then a second preimage on the 144 bits of the randomized digest:
  - about 2^144 classical, 2^72 with Grover;
  - `q` is in the digest, so each evaluation targets one leaf, and multiple used leaves give
    no multi-target gain;
  - `ρ` is chosen by the signer after the prover fixed `txid` (derived from `ss`), so the
    prover cannot mount a birthday attack.
- **Leaf reuse.** Signing two digests with one leaf leaves only the positions where both
  signatures have 1 forced. Model: about 2^-36 … 2^-47 per trial on the message bits. That is
  a practical forgery, so the state rules of 07 §7.13 are essential (finding 3).

### Multi-target and tweaks

- **No tweaks.** The scheme has no public seed and no per-key or per-leaf tweak in
  `F`, `N` or the leaf compression. `F` carries only `k`, and `N` only the level.
- **Chain-end inversions.** A forger can use chain-end inversions only against the key whose
  notes it spends. Every `txid` contains that key's nullifiers, and one transaction has one
  `A`. The targets are therefore at most `2^20 · 152` chain ends: about 2^220 classical, or
  2^110 with Grover, per inversion.
- **Many users.** A prover service holding many users' `nsk` gains nothing from a missing
  tweak. A trial `(q, ρ', txid')` spends one account's notes, so it can only match that
  account's leaf `q`.
- **The digest omits `A`.** The digest absorbs `q` but not `A` or the root, unlike RFC 8391's
  `H_msg`. For the same reason (the `txid` names the account) this does not help a forger.
  It is listed for the external audit (R3).

### The reference checker

- **Independent of the Rust code.** `check_authsig_vectors.py` re-implements every hash, the
  encoding, the signer and the verifier from the spec alone. It reproduces the vectors.
- **One gap.** Its decoder rejects `h > 20`, `q ≥ 2^h`, wrong lengths and non-canonical
  elements, but no vector exercises those rules (`AUTHSIG_AMBIGUITIES.md` item 4). Adding
  such vectors is cheap (note N3).

## Q5: does the coverage census prove what it claims?

### What the tests do prove (confirmed, baseline green)

- **`coverage_2_to_2` / `coverage_8_to_2`.** Every constraint index, the 298 slot constraints
  included, is the only one violated by some tamper. So no constraint is redundant, and
  deleting any whole constraint lets a tampered trace through.
- **`single_cell_census`.** The free cells are exactly the documented ones. A documented free
  cell is read by no constraint, so yes, the free cells are really free. In slot rows they are:
  - registers outside their documented live ranges;
  - the `A` block of gap rows;
  - `A[23]` of phase-2 rows;
  - the unused registers of the QB row.

  No cell that 01 §1.2 needs fixed is among them (Q1.11).
- **`hwslot`.** Native forgeries are rejected, and the prover API works end to end.
- **The factorisation.** It makes every selector identical in all blocks of a region:
  `Factored::new` panics otherwise. A selector entry therefore cannot be lost in one chain
  block alone, only in a whole region (element start, middle or end) or at one row of the head,
  checksum or path region (period 16 to 128).

### What they do not prove

**Constraint indices are not selector rows.** A constraint index is one expression gated by a
selector that is active on many rows. For example, `Step2Out` serves 76 chains and `PathIn`
20 levels, and the carries serve hundreds of transitions. One tamper on one row shows that
the expression matters on that row. It says nothing about the other rows.

**How v1 closed this gap.** Audit 2 (`circuit-audit-2.md`, findings 1 and 3) closed it for the
inputs with three tools, and none of them covers the slot:
- `lifetime_suffix_census`: its `CARRIES` hold only `R_a`, `R_b`, `R[0..10]`, `V`, `DM`, the
  Merkle bit. No slot register and not `AR`.
- `segment_uniformity`: inputs against inputs, outputs against outputs. Not the slot.
- `layout_mutate.py`: stale (note N2).

The slot tampers sample particular rows:
- STEP 0, 1, 24, 144, 145, 151;
- ABS 0, 37, 75;
- levels 0–4 and 19;
- the first zero-bit step;
- one row per register carry.

**The live layout is correct (new census).** `q18_slot_suffix_census` checks the live
transitions of every slot register and of `AR`, written down independently of
`logical_columns`. All are caught: 24 287 in 2→2 and 36 575 in 8→2, all by Slot-group
constraints. The live layout has no missing carry.

**But no test would notice if one were lost (mutation oracle).** Of 2 065 (2→2) and 2 071 (8→2)
minimal mutants, **1 080 / 1 081 survive** every emulated test. The 2→2 survivors by region:

| region | survivors |
|---|---|
| head | 24 |
| element start | 87 |
| element middle | 100 |
| element end | 100 |
| checksum | 276 |
| path | 227 |
| all inputs | 266 |

By the security impact the entry would have if lost:

| impact if the entry were lost | surviving mutants (2→2) | selectors |
|---|---|---|
| **A: spend without the key** (a type-1 note without any signature of its key, or any note with a free owner key) | 360 | `CarryAr` (255 input offsets), `CarryPath` (75, levels 3–19), `PathIn` (15) and `PathOut` (14) at levels 4–18, `GapCopy` at input offset 15 (OK1 → OK2: `ok` becomes `π(free)[0..8]`, so anyone who knows a note's opening and `(ok, d)`, for example an incoming-viewing-key holder, spends it without `sk`, and again under fresh nullifiers) |
| **B: the one-time signature no longer binds the digest** (a forgery from one earlier signature of the leaf, far below 2^144: for example an accumulator reset in the middle region leaves only chains 142–151 constrained, a few trials; replaced `MU` remainders need `r_0` only, 2^24) | 313 | `CarryAccW` 103, `CarryRem` 90, `CarryMu` 53, `CarryPend` 36, `StepIn` 9, `Step1Out` 6, `Step2Out` 6, `AbsOut` 6, `AbsIn` 4 |
| **C: weakening** (free checksum count, about 2^72; `q` decoupled from the path, so multi-target over the used leaves; free chain index, harmless) | 397 | `CarryQ` 232, `CarryKc` 95, `CarryCs` 45, `Pow2V` 17, `CsUpd` 5, `Pow2VRoot`, `RemNext`, `ContRem` |
| D: none (the Merkle placement bit may differ from the checked bit) | 10 | `CarryBit` (inputs) |

The 8→2 numbers are the same, plus one `CarryPend` entry.

**How the mutants were killed.** In 2→2:
- input lifetime-suffix census: 682;
- coverage tampers: 132, of which the slot family of `coverage_*` (the tampers written for the
  298 slot constraints) accounts for only 39;
- honest trace broken (value selectors): 113;
- single-cell census: 58;
- the two `hwslot` trace tampers: nothing beyond the coverage tampers.

**Validation.** Representative survivors were checked as source-level mutants (`KD_Q18_ZERO`,
the same selector edit in prover and verifier) under the whole `kd-circuit --lib` suite:
63 tests, about 110 s each, `run2.log`.

| mutant | impact | `kd-circuit --lib` (63 tests) |
|---|---|---|
| none (baseline) | — | 63 pass |
| M1 `CarryAr`, input offset 4 | A, demonstration 1 | 62 pass; only `transcript_seed_and_order_are_pinned` fails |
| M2 `GapCopy`, input offset 15 (OK1 → OK2) | A: `ok` free in every input | **63 pass** |
| M3 `PathIn`, level 17 | A, demonstration 2 | **63 pass** |
| M4 `StepIn`, middle region, offset 0 | B: 60 chain ends free (≈ 2^44 trials) | 62 pass; only the transcript pin fails |
| M5 `AbsOut`, middle region, offset 14 | B: accumulator reset (a few trials) | **63 pass** |
| M6 `CarryAccW`, middle region, offset 0 | B: accumulator reset | 62 pass; only the transcript pin fails |

**What the transcript pin catches.** `transcript_seed_and_order_are_pinned` hashes the
transcript pattern. The pattern includes the number of periodic columns (`p3-uni-stark`
`transcript.rs`). It fails only when a mutant creates a new pattern column, as M1, M4 and M6 do.
It is a change detector: it fails just as well on an intended layout change, and it is
re-pinned with every one.

**Would the new census have helped?** It was run under the mutants (`census_mutants.log`). It
catches carry and write-into-next-row losses:
- M1: 16 uncaught `AR` transitions;
- M6 and M5: 480 uncaught `ACCW` transitions each.

It does not catch a same-row binding: M3, the `LEFT = S[2..10]` of `PathIn`, passes the census.
The census and per-region tampers are therefore both needed (fix below).

**The only remaining safety net is a change detector.**
- **Why the epoch pins see a selector change.** The epoch leaf relations verify transaction
  proofs in-circuit against `TxAir::new` (`kd-epoch/src/leaf.rs`), and the recursive verifier
  builds every periodic column into the circuit as `define_const` constants
  (`vendor/plonky3-recursion/recursion/src/verifier/periodic.rs`). A changed selector value
  therefore changes the leaf relations' keys. The non-ignored workspace test
  `kd-epoch/tests/keys.rs::v1_leaf_and_level_two_keys_regenerate_to_their_pins` would then
  fail.
- **Not verified experimentally.** This is argued from the code. An experimental check with M3
  was stopped after half an hour in the build server's heavy-lock queue (`run4.log`).
- **Why that is not enough.** Like the transcript pin, it says "something changed", not
  "something is unsound". Every intended layout change re-pins both (D155: `epoch-tool keygen
  --set v1`). An entry lost during such a change, the moment it is most likely, passes once the
  pins are regenerated.

## Findings

| # | severity | finding | status |
|---|---|---|---|
| 1 | medium (assurance) | No test protects most selector-pattern entries of the slot and of the new input rows. 1 080 of 2 065 minimal mutants survive, 360 of them spend-without-key. One lost entry (`AR` carry; `PathIn` on a pass level) gives a type-1 spend with no signature; the soundness tests stay green | **demonstrated**: two forged proofs verify against one-entry mutants, the real verifier rejects them; six mutants run under the full `kd-circuit` suite |
| 2 | medium (wallet protocol, D157) | The signer does not check the change output's self-channel fields: a compromised prover can lock the change (and hide payments) | **demonstrated** by the existing signer test, argued for the consequences |
| 3 | low (spec 07 §7.13, D156) | Restore floor assumes one signature per counter; re-signing a `txid` breaks it; the software signer's state is not `fsync`ed | argued |
| N1 | note | 01 §1.2's domain-separation sentence does not cover later `H` chunks and `H2` (harmless) | argued |
| N2 | note | Stale documentation and tooling around the slot | — |
| N3 | note | The independent checker's decoder rules are not exercised by any vector | — |

### Finding 1: the suite does not protect the slot's selector pattern (medium, assurance)

**What is wrong.** The live AIR is correct: Q1, the new suffix census, and no accepted tamper.
But the tests that were meant to keep it correct protect constraint expressions, not the rows
they act on (Q5). More than half of the minimal selector-entry mutants survive. 360 of them,
if they happened, would let a note be spent without the key.

**How this came about.** Audit 2 had closed the same gap for v1 (its findings 1 and 3) with
the suffix census, segment uniformity and `layout_mutate.py`. The block layout of D153 brought
new rows into the slot and into the inputs: the `AR` carry, the copy gaps, the type-flag mux.
None of the three tools covers them.

**Demonstration 1 (`q18_demo_ar_gap`, `run1.log`).**
- **The mutant.** `CarryAr` is cleared at segment offset 4 of every input, a single
  pattern entry.
- **The forged trace.**
  - The slot carries a fresh one-time key's signature on the transaction's `txid`, as a
    dummy.
  - `AR` holds the dummy's `A` up to input 0's row 4, then the victim's `A_K`.
  - Input 0 is a real type-1 note of the base key `K`. It absorbs `A_K` at its AK.4 (offset 9)
    and proves membership.
- **What the real AIR says.** It violates exactly the 8 `AR` carry constraints on row 1348.
- **What the mutant says.** It accepts the trace, and a STARK proof of it (V1 parameters)
  verifies against the mutant AIR and is rejected by the real one.
- **Result.** With `nsk` and no signature of `K`, the note is spent.

**Demonstration 2 (`q18_demo_pathin_gap`, `run2.log`).**
- **The mutant.** `PathIn` is cleared on level 17's phase-0 row, a single entry of the path
  pattern.
- **The forged trace.**
  - The slot runs the chains and leaf of a random one-time key, with `h = 3` and `q = 0`.
    Levels 3–19 are pass levels.
  - At level 17 the pass-through register `LEFT` is set to the victim key's XMSS root. That
    root is known from any earlier signature (leaf and path).
  - The root reaches AUTH with `h = 3`, which gives exactly the victim's `A_K`.
  - Input 0, a type-1 note of `K`, verifies.
- **What the real AIR says.** It violates exactly the 8 constraints `LEFT = S[2..10]` on row
  1322.
- **What the mutant says.** It accepts the trace, and a STARK proof of it verifies against the
  mutant AIR. The real verifier rejects it.
- **Result.** No signature of `K` is used at all.
- **Reach.** The same holds for every level from 4 to 18 for keys of height at most that level.
  The reference signer's default `h = 16` is affected at levels 16–18.

**Fix (suggested).**
1. **Extend `lifetime_suffix_census`** to the slot registers and `AR`. The live-transition list
   of `q18_slot_suffix_census` is a ready start, written from the documented semantics. It kills
   the carry and next-row-write mutants (M1, M5, M6), but not same-row bindings (M3).
2. **Port `layout_mutate.py` to the block layout** with the two mutant kinds of the oracle (a
   pattern entry of one region; one segment offset in all inputs). Then add precise tampers
   until every survivor is either killed or documented as equivalent. Likely tampers:
   - a β = 0 end tamper and an `ACCW` / `MU` / `REM` jump in every region kind (start, middle,
     end, checksum);
   - for every path level, a `LEFT` jump and a skipped placement on a pass level (a base key
     of height ≤ 3 makes levels 3–19 pass levels; a second base of height 20 covers the real
     levels);
   - a jump of `AR` from every input offset, or `AR` in the suffix census;
   - a tamper of every copy gap a permutation output crosses (OK1 → OK2 in inputs; the path
     gaps), not only the dummy's last idle gap.
3. **Keep the oracle as an `#[ignore]` test** next to the census, so that the next layout change
   (m-of-n, type 2) reruns it.

### Finding 2: the signer does not check the change output's channel fields (medium)

- **What the signer checks.** 07 §7.14 checks every output's `cm` against the opening
  `(pd, v, rcm)` and that `pd` is the recipient's or the account's `pd_int`. It then concludes
  that "a signer that checked both outputs knows where every coin of the inputs goes".
- **What it does not check.** At the level of `pd` the conclusion holds. But a change note is
  the account's only if it can be found and opened:
  - `tag = KDF("tag", self_a, n, 8)`;
  - `rcm = KDF_F("out-rcm", self_a, n, rho, 8)`;
  - `enc_v = v ⊕ KDF("out-mask", self_a, n, rho, 8)` (03 §3.2).

  Neither the spec nor `SoftwareSigner::check` checks these, and the signing request does not
  even carry the change counter `n`.
- **Demonstration.** The existing test `signer::tests::signs_checked_requests_and_keeps_state`
  signs a request whose change output has `rcm = [70 … 77]`, `tag = [1; 8]` and
  `enc_v = 0`. None of these is derived from `self_a`, and the signer accepts the request.
- **Exploit sketch** (a compromised PC, the threat the authorized account exists for):
  1. The PC builds an honest-looking payment whose change goes to `pd_int` with a random `rcm`
     and a garbage `tag` and `enc_v`.
  2. The signer shows the right recipient, value, change and fee. The user confirms, and the
     transaction is mined.
  3. A clean wallet on the same seed (after a restore, or a second wallet) never finds the
     change: the tag misses, and the `cm` check with the derived `rcm` fails. It cannot spend
     the change either, because `rcm` is unknown.
  4. The attacker cannot spend it either (no signature), but it holds `rcm` and can demand a
     ransom.
- **Scale.** Repeated over a few transactions, the attack locks most of the balance. The same
  freedom lets the PC make the payee's output undetectable (garbage `tag` or `ct`), so the
  payee does not see the payment. That part is the payer's problem in 04 §4.2's model, but
  here the "payer" is the user's own compromised PC.
- **Fix (suggested).** Put the change counter `n` into the signing request. The signer derives
  `self_a` (it already derives `out_a` for `pd_int`) and checks `tag`, `rcm` and `enc_v` of
  every `Pays::Change` output. It also checks that `n` lies within the self channel's gap
  window as the prover reports it. Checking deposit and contact outputs is possible as well,
  given `K` (R6).

### Finding 3: the restore-floor argument and signer durability (low)

- **The argument.** 07 §7.13 bounds the leaves used by "the number of self-channel counters it
  has reserved". This assumes one signature per counter. The same section says that
  "re-signing the same `txid` uses a new leaf as well". A prover that asks again for the same
  transaction (for example after a transport error, the natural thing for a device
  integration) uses two leaves for one counter. After a restore, the floor can then lie below
  a used leaf. A restored signer would reuse that leaf, and whoever saw both signatures (the
  prover) can forge (Q4, leaf reuse).
- **The reference wallet is safe.** Any signer error abandons the transaction, keeps its
  counters and rebuilds with fresh ones (`build.rs`, signing flow). The spec should state
  this as a rule: "a prover never requests a second signature for a `txid`; it abandons the
  transaction and rebuilds it with new counters".
- **Durability.** `SoftwareSigner::persist` writes the high-water mark with `write` and
  `rename`, without `sync_all`. A power loss right after a signature can bring back the old
  mark. The wallet's database copy is written only after the signature was returned. 07
  §7.13 says the mark is persisted before release. For a device that means non-volatile
  memory; for the software signer it should mean an `fsync` of the file and of its directory
  before the signature is returned. Exploiting this needs a crash and a malicious prover, so
  it is low.

### Notes

- **N1.** Domain separation (Q4). Suggested wording for 01 §1.2: "a slot hash input cannot
  equal the first permutation input of `H` (its `state[0]` is another `ds`); later `H`
  chunks and `H2` inputs carry permutation outputs or nonzero siblings where the slot inputs
  have fixed zeros, so a coincidence needs a 6-element (≥ 2^186) match".
- **N2.** Stale documentation and tooling:
  - the `layout.rs` header still mentions the `hw-slot` feature;
  - `trace.rs` keeps residues of the removed feature notes ("Signature slot .", "Owner type :",
    "computed by the slot .");
  - design §12.4 still calls "a precise tamper for every slot constraint" open work, though
    `docs/state-of-project.md` records it as done;
  - `crates/kd-circuit/scripts/layout_mutate.py` (audit 2's selector-mutation tool) patches
    `periodic_columns`, which no longer exists, so it cannot run on the block layout. That is
    one of the reasons for finding 1;
  - the `coverage.rs` header says "every constraint is exercised by a test that fails if it is
    weakened". That holds for removing a whole constraint, not for narrowing its selector
    (finding 1).
- **N3.** Add vectors with `h = 21`, `q ≥ 2^h`, a trailing byte and an element `≥ p` to
  `authsig.json`, so that both decoders' rejection rules are tested (`AUTHSIG_AMBIGUITIES.md`
  item 4).

## Residual items for the external audit

- **R1. A machine-checked statement of the slot** (04 §4.4). The extraction argument of Q2 is a
  hand proof over about 300 constraints and a 1 344-row schedule. The census, the oracle and
  the tampers of this review test it but do not prove it. The slot is the natural first
  target for the DSL/Lean check that 04 §4.4 requires.
- **R2. Instantiation of the scheme on Poseidon2** (D152 "the instantiation on `π` is ours").
  Four questions:
  - Compression-mode truncated permutations without capacity in `F`, `N`, `A` and `μ`.
  - A Davies–Meyer-style feed-forward only in the leaf chain.
  - 248-bit chain values and the multi-target bounds of Q4.
  - The 144-bit digest. Its 2^72 Grover bound is the weakest link, and the owner accepted it
    as NIST category 1 (OD4′).
- **R3. No tweaks or public seed** in `F`, `N` and the leaf, and no `A` in `μ`. Q4 argues why
  the `txid` makes this harmless today. The argument breaks if a future design lets one
  transaction carry several auth roots (m-of-n, type 2), or lets a signature authorize
  something other than a `txid` that names the account's nullifiers. Type 2 should therefore
  re-derive the bounds, and probably add the key's `A` and a leaf address to the hashes.
- **R4. Soundness accounting of the factored selectors.** A region indicator has period `N`,
  so each factored selector term contributes degree 2 in periodic columns. The project
  calculator and Plonky3's quotient degree should be confirmed to use degree 4 for the
  composition, including these columns. Today honest proofs verify and `MAX_DEGREE = 4`, so a
  mismatch would show as a completeness failure, not a soundness one.
- **R5. The epoch leaf relations' in-circuit verifier of the slot AIR** (D155): its periodic
  columns must equal `Factored::columns` for both shapes. This was not reviewed here.
- **R6. Device protocol** (07 §7.14, future work).
  - **Recipient display.** The reference software signer displays the recipient as a 32-byte
    `pd`, which `Pays::Recipient` takes from the prover's request. A device must display
    something a user can compare with the intended address. A full address has 2 020
    characters, so this probably means a fingerprint or the `kdd`/contact name.
  - **The anchor's `F_min`** is the one value the signer cannot check (07 §7.14).
  - **Recipient output fields.** Checking `tag`, `enc_v` and `rcm` of a recipient's output
    (deposit and contact channels) would also protect the payee from a compromised prover.
    See finding 2 for the change output.

## Reproduction

**Scratch copy.** `private benchmark working directory (path omitted)` is historical-commit-034 plus the experiment
patches `patch_q18.py` and `patch_q18b.py` … `patch_q18e.py`. The experiments are:

- `Factored::from_logical`, `TxAir::with_logical`;
- `Tamper::SlotJumps` widened to 8 entries;
- source-mutant hooks `KD_Q18_ZERO=sel:row,…` and `KD_Q18_ZERO_IN=sel:offset` in
  `logical_columns`;
- the tests `q18_slot_suffix_census`, `q18_mutation_oracle`, `q18_demo_ar_gap` and
  `q18_demo_pathin_gap`, appended to `tests/coverage.rs`.

**Commands.**

```sh
cd private benchmark working directory (path omitted)
. private benchmark working directory (path omitted)
export CARGO_TARGET_DIR=private benchmark working directory (path omitted) RAYON_NUM_THREADS=6
cargo test -p kd-circuit --lib -- --ignored --nocapture tests::coverage::q18_slot_suffix_census
Q18_NIN=2 cargo test -p kd-circuit --lib -- --ignored --nocapture tests::coverage::q18_mutation_oracle
Q18_AR_OFFSET=4 cargo test -p kd-circuit --lib -- --ignored --nocapture tests::coverage::q18_demo_ar_gap
Q18_PATH_LEVEL=17 cargo test -p kd-circuit --lib -- --ignored --nocapture tests::coverage::q18_demo_pathin_gap
KD_Q18_ZERO=61:1322 cargo test -p kd-circuit --lib    # a source-level mutant (M3), full suite
KD_Q18_ZERO_IN=38:15 cargo test -p kd-circuit --lib   # M2
```

**Logs.** All in the same directory:
- `base.log`: the baseline;
- `run1.log`: the census, demonstration 1 and the oracle summaries;
- `oracle2.log`, `oracle8.log`: every survivor, with its `KD_Q18_ZERO` value;
- `run2.log`: demonstration 2 and the six source-level mutants;
- `census_mutants.log`;
- `run4.log`: the epoch-pin check, stopped in the lock queue.

**Python models.** `q18_model.py` (same directory, stdlib only, `python3 -I`):
- the decompositions of `μ_e`;
- an exhaustive no-forgery check of the `w = 2` checksum for 1–14 message bits;
- the coverage of a forger who holds two signatures of one leaf.
