# Q3 — simulation-extractability of the transaction and epoch proofs

**Status (2026-11-13): Q3 is reduced to an explicit assumption (D141). It is not closed.**
Mainnet stays gated on an external check of that assumption.

**History.**

- *Review of 2026-11-12, owner decisions:*
  - no transaction-format change;
  - the PRF tag is rejected;
  - the tests of §7.3 are added;
  - the argument goes to an independent review.
- *Independent review, owner decisions of 2026-11-13:*
  - Q3 is restated as "reduced to an explicit assumption" rather than closed;
  - the epoch chain proofs are to become **hiding** (zero-knowledge), so that the transaction
    argument also covers the outer epoch proof; this was a planned change, §9;
  - the review's corrections are applied in this text: adaptive KS, the reprogramming term, the
    grinding simulator, the ZK precondition, citations, and the batch replay order.
- *Measurement and owner decision of 2026-11-13 (D145):* hiding node proofs were prototyped and
  measured far over budget (§10). The owner chose option C: the proofs stay non-hiding and the
  chain step loses its payoff instead. The chain step is no longer a payee position; its units
  go to the root position, and the chain statement's `Y` reuses the root's `pd` (§10.1).

§7.1 shows the spec diff as first proposed. The applied wording is in spec 04, 08 and README
D141.

**The explicit assumption (A-Q3).** Two properties of the Plonky3 hiding uni-STARK as
configured for krado's transaction circuit:

- *adaptive* QROM knowledge soundness;
- QROM zero knowledge.

In both, the Poseidon2 duplex challenger is modelled as a **programmable prefix random
oracle** (a random oracle on the whole transcript prefix), and the Merkle hash as a random
oracle.

**Question (08 §8.6, Q3).** Is the STARK + Fiat–Shamir construction that krado uses
simulation-extractable (SE) in the QROM, for transaction **and** epoch proofs? If not, which
binding mechanism closes the gap? If a binding mechanism were needed, the transaction format
would change.

**Verdict (summary).** No format change. Q3 is reduced to A-Q3 for transactions. For epoch
proofs, the chain step's payoff is removed (D145) instead of making the chain proofs hiding.

1. **The binding mechanism already exists.**
   - `txid` is a SHA3-256 digest of the whole serialised transaction (version, kind bits, fee
     tier, anchor, nullifiers, `cm`, tags, `enc_v`, first-contact ciphertexts), and `txid` is a
     public input of the transaction proof.
   - The vendored Plonky3 transcript absorbs every public value after the trace commitment and
     before the first challenge.
   - Every `EpochProof` field except the proof bytes (`epoch`, `n_leaves`, the payee list via
     `Y`) is in the chain statement, which is absorbed before the first challenge and
     constrained by the statement AIR.
   - Every change to a transaction or claim therefore changes the statement (§3).
2. **What remains is not plain knowledge soundness.** The mauled statement is still *true*:
   `txid` takes part in no constraint, so the victim's witness satisfies it. The mauler has also
   seen honest proofs. The notion needed is **weak (true-)simulation-extractability**. Strong SE
   is not needed (§5.1).
3. **Weak SE reduces to A-Q3** by an "oracle splicing" reduction that never rewinds (§5.2), under
   two structural conditions that hold in the code: the statement is absorbed before the first
   challenge, and the ZK simulator programs only challenge points that carry the statement and
   a salted commitment root. This is a proof sketch written for this project, not a published
   theorem.
   - In the ROM, a stronger (UC) result is proven for BCS (Chiesa–Fenzi, TCC 2024), and
     Atapoor–Delpech de Saint Guilhem–Al Kindi apply it to a DEEP-ALI + FRI STARK.
   - In the QROM, no published theorem gives SE of BCS-type arguments (§4.2).
4. **A-Q3 is partly shared with "no theft" but not fully proven.**
   - Adaptive QROM KS of BCS follows from post-quantum state-restoration security
     (Chiesa–Di–Hu–Zheng, EUROCRYPT 2026, straight-line extraction), which classical RBR
     soundness implies.
   - RBR KS of the *exact* AIR + DEEP-ALI + FRI protocol is not proven: batching by powers of
     one `α` costs a factor `t` in Block et al., and grinding is not analysed.
   - Model gap: GHHM21 reprograms a uniform random function, whereas krado's challenger is a
     duplex over a public permutation with inverse queries. Alagic–Carolan–Majenz–Tokat cover
     only the sponge, and Chiesa–Orrù's duplex result is classical.
   - QROM ZK needs Plonky3's hiding uni-STARK to satisfy an HVZK lemma, which is an open item
     (§5.3).
5. **Epoch proofs (§5.4).** Node proofs are not zero-knowledge today. The reduction then has no
   simulator, and "weak SE from KS without ZK" does not hold: the reduction would hold `t` and
   every child. The open case is a relayer, without `t`, mauling the chain position's `pd` in a
   published `C_E`. The exposed share is `U_CHAIN / U(n)`, ≈ 5/12 of the payout at `n = 1` and
   far less in large epochs. **First owner decision:** make the chain proofs `B_0`, `C_E` and
   their recursive levels hiding (§9). It was measured far over budget (§10). **Final owner
   decision (D145, option C):** the proofs stay non-hiding; the chain step is no longer a payee
   position, its units go to the root position, and the chain statement's `Y` reuses the root's
   `pd`. The open case then has no payoff: every payout change needs a new `t'`. Inner levels
   stay under Q17.
6. **No cheap binding mechanism improves on this.** The options were a PRF tag (as in Zcash
   Sprout), a signature, constraining `txid`, or a krado transcript label. None removes the need
   for KS + ZK, and the first two cost permanent chain bytes (§5.5).

---

## 1. The threat

08 §8.5 ("Why simulation-extractability matters") describes the attack. A relaying node
receives a valid `(Tx, Witness)`. It tries to produce `(Tx', Witness')` with the same
nullifiers but different tags, `enc_v` or first-contact ciphertext, so that the recipient can
never derive `rcm`. The funds are then burned. A second goal is to redirect value, which would
need different `cm_out`. A mauled epoch proof would let a relayer or miner change the
positional payee list and redirect aggregator rewards.

The attacker does not know the spending keys (`sk`) or the note openings, and it has
unbounded access to honest proofs, chain data and mempool data. For epoch proofs the attacker
does not hold the cooperating provers' internal node proofs (the `T_E` root and below). All of
the epoch's *data* is public.

## 2. Notions

`Π = (P, V)` is a non-interactive argument for a relation `R`, in the random-oracle model
(ROM: the oracle `O` is a random function) or the quantum ROM (QROM: the adversary queries `O`
in superposition).

| notion | the adversary gets | it wins if it outputs `(x*, π*)` with `V(x*, π*) = 1` and … |
|---|---|---|
| soundness | `O` | `x* ∉ L(R)` |
| knowledge soundness (KS) / argument of knowledge | `O` | no extractor finds `w` with `(x*, w) ∈ R` |
| zero knowledge (ZK, NIZK in the (Q)ROM) | — | a simulator that may *program* `O` produces proofs indistinguishable from honest ones |
| simulation soundness | `O`, simulated proofs for chosen `x_i` | `x* ∉ L(R)`, `x* ∉ {x_i}` |
| **weak SE** (SE for new statements) | `O`, simulated proofs for chosen `x_i` | no extractor finds a witness for `x*`, **`x* ∉ {x_i}`** |
| true-simulation extractability (tSE, Dodis–Haralambiev–López-Alt–Wichs 2010) | as weak SE, but simulated proofs only for *true* `x_i` | as weak SE |
| **strong SE** | as weak SE | no extractor succeeds, `(x*, π*) ∉ {(x_i, π_i)}` |
| signature of knowledge (Chase–Lysyanskaya 2006) | a message `m` inside the statement | weak SE over `(x, m)` |

Simulation soundness is useless here. Every statement an attacker would want to prove is
*true*: the victim's witness satisfies it, because `txid` is unconstrained (§5.1). Information
theory does not help either. The protocol hashes compress, so other witnesses for almost every
statement exist even where the victim's does not fit. Only knowledge-type notions express
"the attacker would need `sk`".

## 3. What krado binds

### 3.1 Transaction (03 §3.5, 04 §4.2)

The statement is `pool_id ‖ root ‖ nf[0..n_in] ‖ cm_out[0] ‖ cm_out[1] ‖ limbs(fee) ‖
pack_fixed(txid)`. The verifier assembles it from chain data
(`kd-consensus/src/state.rs::tx_statement`, `kd-core/src/statement.rs::TxStatement::to_elements`).

| `Tx` field | bound by | changed by a mauler → |
|---|---|---|
| `version` | `txid` (and decoding rejects `≠ 1`) | new `txid` |
| `kind` bit 0 (shape) | `txid`; the shape also selects the AIR and the public-value count | new `txid`, other AIR |
| `kind` bits 1–2 (first-contact flags) | `txid`; `nominal_weight` → `fee` | new `txid` (and `fee`) |
| `kind` bits 3, 6–7 | `txid`; MUST be 0 | invalid / new `txid` |
| `kind` bits 4–5 (fee tier) | `txid`; `fee` | new `txid`, new `fee` |
| `anchor` | `txid`; resolves `root` and `F_min` → `fee` | new `txid`, `root`, `fee` |
| `nullifiers` | `txid`; `nf[]` constrained | new `txid` and a false statement |
| `cm` of each output | `txid`; `cm_out[]` constrained | new `txid` and a false statement |
| `tag`, `enc_v`, `ct` | `txid` only (not checked by the circuit) | new `txid` |
| `Witness` (proof bytes) | `wtxid`, `witness_root`; **not** `txid` | same transaction, other proof (§3.4) |

There is no memo, no extra field and no transparent component (03 §3.5). `txid =
SHA3-256("krado/v1/txid" ‖ serialize(Tx))` is computed over `tx.encode()`
(`kd-core/src/ids.rs`), and `pack_fixed` (32 bytes → 11 elements of 3 bytes each) is injective.
`txid` is the 11-element tail of the public values. The tests in `kd-circuit/src/tests.rs`
flip bytes 0, 13 and 31 of `txid` (and every other statement field) and expect rejection.

**The txid digest is the "digest of the whole transaction" option of the brief.** It already
binds every byte of the transaction into the statement, and through the statement into the
transcript.

### 3.2 Transaction transcript (vendored `p3-uni-stark` 0.9.0-rc.2, `p3-challenger` fs)

The order of the transcript, from `vendor/plonky3/p3-uni-stark/src/transcript.rs` (prover and
verifier share one description, `StarkShape::pattern`) and `p3-challenger/src/fs/`:

1. **Seed** (`DomainSeparator::seed`). The protocol id `[version 1 | "p3-uni-stark" | len]` (64
   bytes), the hash of the interaction pattern (which fixes the step sequence and the
   *public-value count*), and the length-prefixed instance label: committed and base trace
   heights, main and preprocessed widths, periodic-column count, quotient-chunk count and the
   next-row flags. Then a terminator byte.
2. The trace commitment (Merkle root, 12 elements; salted leaves).
3. **All public values**, as `Kind::Public` with `Length::Fixed(num_public_values)`. The
   verifier rejects a public-value vector of another length (`PublicValuesLengthMismatch`).
4. `alpha` (the first challenge).
5. The quotient commitment, which with D44 also holds the randomizer `R`. Then `zeta`. The OOD
   grind step exists in the transcript format, but V1 sets 0 bits, so it is absent.
6. The FRI PCS is a bracketed sub-protocol on the same sponge (`p3-fri/src/pcs_transcript.rs`):
   every claimed evaluation, the batch grind (0 bits in V1), the batching challenge, then the
   low-degree test. V1 has 0 commit-phase grinding bits and a single **20-bit query grind**
   before the query indices.
   (commit rounds with grinding, final polynomial, query grind, query indices).

**Answer to the brief's question.** The public values are *not* observed before every
commitment: the trace commitment comes first. They are observed after the seed and before
*any challenge*, and that is the order Fiat–Shamir security needs. Every challenge (`alpha`,
`zeta`, all FRI challenges and query indices) is a function of a sponge state that has
absorbed the whole statement, so this is the "strong" Fiat–Shamir of Bernhard–Pereira–
Warinschi (2012). In the (Q)ROM, absorbing the statement before the first commitment would
add nothing, because the commitment and the statement enter the same oracle call before
`alpha`.

**Not bound in the transcript:** the AIR's constraint polynomials ("Two AIRs of identical
shape whose constraints differ therefore share a seed", `transcript.rs`), and any
krado-specific label. Neither matters for SE of one fixed relation. The verifier evaluates
*its own* AIR at `zeta`, and the AIR is selected by the statement's shape. Proofs from another
system with an identical shape are useless here: the statement contains `pool_id` and the
`"krado/v1/txid"`-labelled `txid`, and the verifier checks its own constraints. §7.3 lists the
code checks that keep this true.

### 3.3 Epoch proofs (04 §4.5, 05 §5.10)

`EpochProof = {epoch, n_leaves, payees[P(n_leaves)], proof}`. The chain statement is
`limbs16_u64(E) ‖ R_{last(E)} ‖ A_E ‖ VK_C ‖ Y ‖ [n] ‖ [d(n)] ‖ 0^2`:

| `EpochProof` / claim data | bound by |
|---|---|
| `epoch` | `E` (and `A_E`) |
| `n_leaves` | `n`, `d(n)` |
| `payees` (positional list: values, order, count) | `Y`, recomputed natively (04 §4.5.7); count = `P(n)` |
| `proof` | `epoch_root` in the header (and `epoch_proof_id`) |
| the claiming block's payee outputs and leaf counts | consensus rule 5 (05 §5.4): equal to the proof's list and `n_leaves`; values split natively |
| the chain (headers, state roots, economics) | `R_{last(E)}`, `A_E` (every `rec_h` of epochs `0 … E`) |

Transcript and checks: `CircuitVerifier::verify` (`vendor/plonky3-recursion/circuit-prover/
src/batch_stark_prover.rs`) puts the *caller's* 56-element statement into the public values
of the statement table and rejects a proof whose attached statement differs. The batch-STARK
transcript (`p3-batch-stark` 0.9.0-rc.2, `transcript.rs`) runs in this order:

1. seed (`"p3-batch-stark"`, instance count, widths, public-value counts);
2. the per-instance degree bits (`instance_bindings`);
3. the main commitment;
4. the public values of every instance;
5. the preprocessed commitment (the relation's pinned key);
6. the lookup grind and the lookup challenges, then `alpha`.

Unlike the transaction's `txid`, the statement elements are *also* constrained: the statement
AIR connects them to circuit values, and `Y` is computed in-circuit from the node's `pd` witness
and its children's `Y`.

Inside the recursion, the in-circuit verifier of a batch child replays the same order
(`vendor/plonky3-recursion/recursion/src/verifier/batch_stark.rs`, ≈ lines 1238–1257): seed,
per-instance extended degree bits, main commitment, public values, preprocessed commitment,
lookup challenges, `alpha`. The uni-STARK replay in `recursion/src/types/challenges.rs` is the
one that applies to transaction proofs verified inside `L2` / `L8` leaves.

### 3.4 Malleability in practice (answer to question 1)

- **Changing any byte of a transaction** changes `txid` (SHA3-256 collision resistance), so the
  statement is new. A mauler then needs an accepting proof for a new statement, which is
  exactly what weak SE rules out. This covers redirecting outputs (new `cm_out`), changing the
  fee (new tier or anchor), and replacing tags, `enc_v` or `ct` (the "burn" attack). krado has
  no memo field.
- **Replaying a proof** for the same `Tx` at another height changes `root` and/or `fee` when the
  anchor resolves differently. The proof then fails, which is the intended effect.
- **Changing only the proof bytes** (another valid proof for the same statement) would need
  *strong* SE to exclude. It does not affect funds: `txid` and the effect of the transaction
  are the same. Only `wtxid` changes, which is at most a relay nuisance. Canonical decoding
  (re-encoding check, pinned `degree_bits`, zero-pinned unused grinding witnesses) removes
  trivial encoding malleability. A different *valid* proof needs a re-run of FRI openings at
  fresh query positions, which needs the committed (salted) codewords.
- **Epoch claims.** Changing any payee entry changes `Y`, so the chain statement is new. A
  miner cannot alter the list of a proof it includes (rule 5 ties the coinbase to the list).
  Changing `pd` at the chain position legitimately needs `C_{E−1}` (public) and the `T_E` root
  (held by cooperating provers): that is `U_CHAIN` units of work. Changing a task or upper
  position needs that node's children's proofs and re-proving every ancestor (04 §4.5.7). A
  *mauler* that has only `C_E` would have to produce a proof for a new chain statement without
  a witness. Weak SE of the outer proof would rule this out, but it needs zero knowledge, which
  epoch proofs do not have. Since D145 (§10.1) the chain step has no `pd` of its own: the
  chain statement's `Y` uses the root's `pd`, so the only maulable payee input left needs a new
  `t'` (Q17). Before D145 the exposed share was the chain position's `U_CHAIN / U(n)`.
- **Inputs of several owners** (04 §4.2 notes). The prover knows every input's witness, so any
  party able to prove the transaction can re-prove it anyway. Malleability adds nothing there.

## 4. State of the art (literature review)

Each claim below is marked **proven** (a theorem in a refereed paper or book), **sketch** (a
proof sketch in a paper), or **folklore / open**. *Verification:* Cloudflare blocked eprint
PDFs during this review. CMS19 and CF24 were therefore read through their abstracts, the TCC
2024 slides of CF24, verbatim restatements in refereed follow-ups (Atapoor et al., CiC 2026;
Block–Garreta–Tiwari–Zając), and the Chiesa–Yogev book. The arXiv papers, the book, BGKTTZ23
(ASIACRYPT version), FFKRZ23 / FFR24, the Plonky3 audit and the GitHub advisories were read in
full. Items not checked against the original text are marked as such.

### 4.1 Fiat–Shamir / BCS soundness and knowledge soundness

| result | model | statement | status |
|---|---|---|---|
| Ben-Sasson–Chiesa–Spooner, "Interactive Oracle Proofs", TCC 2016 (BCS16) | ROM | IOP + Merkle + FS → NARG; soundness from state-restoration soundness | proven |
| Chiesa–Manohar–Spooner, "Succinct Arguments in the Quantum Random Oracle Model", TCC 2019, eprint 2019/834 (CMS19) | **QROM** | Micali is unconditionally sound in the QROM (via a "lifting lemma"); zero knowledge and proof of knowledge are stated **for Micali** ("inherits the zero-knowledge and proof-of-knowledge properties of the underlying PCP"); the technique extends to BCS for IOPs with **round-by-round (RBR) soundness**, error `O(t²·ε_rbr + t³/2^λ)` against `t` quantum queries (restated by Block–Garreta–Tiwari–Zając, Cor. 1.6). Knowledge soundness of BCS there is **non-adaptive** (the statement fixed in advance); the §5.2 reduction needs adaptive KS, so CMS19 alone does not suffice | proven (KS of BCS: non-adaptive) |
| Chiesa–Di–Hu–Zheng, "How to Prove Post-Quantum Security for Succinct Non-Interactive Reductions", EUROCRYPT 2026, eprint 2025/2166 | **QROM** | BCS-style constructions are QROM-secure from post-quantum state-restoration security, which classical RBR (knowledge) soundness implies; **adaptive, straight-line quantum extraction**; Merkle trees are quantum-extractable vector commitments. This is the source of the *adaptive* QROM KS the §5.2 reduction needs | proven (abstract only read) |
| Block–Garreta–Katz–Thaler–Tiwari–Zając, "Fiat–Shamir Security of FRI and Related SNARKs", ASIACRYPT 2023, eprint 2023/1071 (BGKTTZ23) | ROM (QROM via CMS19) | Thm 6: RBR soundness **and RBR knowledge soundness** of FRI in the Johnson regime, error `max{(m+½)^7·|L0|²/(3ρ^{3/2}|F|), (1−δ)^ℓ}`; Thm 7: batched FRI with independent batching coefficients; batching by **powers of one `α`** (what Plonky3 does) is covered with a loss of a factor `t` (the number of batched functions); Thm 4/5: a generic Plonk-like IOP with batched FRI (Plonky2's design); FS bound `Q·ε_rbr + 3(Q²+1)/2^κ`; the authors call FRI under FS "unconditionally secure in the QROM" via CMS19. ethSTARK / DEEP-ALI (Plonky3's uni-STARK structure) is only **outlined**; nothing on ZK or SE, and **grinding is not analysed** | proven (DEEP-ALI: sketch; grinding: not covered) |
| Garreta–Mohnblatt–Wagner, TCC 2026, eprint 2025/1993 | ROM | simplified RBR proof of FRI, batched FRI from v3 on | proven (not read in full) |
| Block–Tiwari, SCN 2024, eprint 2024/1161 | — | deployed FRI parameters are 21–63 bits below their conjectured level under provable bounds | proven; krado uses proven bounds only (D6, D44) |
| Chiesa–Orrù, "A Fiat–Shamir Transformation From Duplex Sponges", TCC 2025, eprint 2025/536 | ideal permutation (classical) | FS with a duplex-sponge transcript (Plonky3's `DuplexChallenger` structure) is as secure as FS with a random oracle | proven (abstract only; nothing quantum, ZK or SE claimed) |
| Alagic–Carolan–Majenz–Tokat, "The Sponge is Quantum Indifferentiable", FOCS 2025, arXiv 2504.16887 | quantum | the sponge over a random permutation is indifferentiable from a RO against quantum adversaries, bound `O(poly(q)·2^{−min(r,c)/4})` | proven; duplex mode and inverse queries **not checked** |

Two caveats apply to every row. First, the ROM and QROM proofs treat the hash as an ideal
object; for Poseidon2 this is a heuristic, and the classical transfer to the ideal-permutation
model of krado's Merkle trees is the argument of `docs/benchmarks/circuit-params.md`, not a
published theorem. Second, no published theorem states RBR knowledge soundness of *exactly*
Plonky3's AIR + DEEP-ALI + FRI protocol. Batching by powers of one `α` costs a factor `t` in
BGKTTZ23, and the query grinding (20 bits) is not analysed there. The project's soundness
calculator composes ethSTARK and BCIKS20 terms. This gap is shared with "no theft" and the
128-bit claim, and it is part of the explicit assumption A-Q3. Third, the QROM analyses
reprogram or extract from a uniform random function. krado's challenger is a duplex over a
public permutation with inverse queries: Alagic et al. cover the sponge only, and Chiesa–Orrù's
duplex result is classical.

### 4.2 Simulation-extractability and UC security

| result | model | statement | status |
|---|---|---|---|
| Faust–Kohlweiss–Marson–Venturi, "On the Non-malleability of the Fiat–Shamir Transform", INDOCRYPT 2012, eprint 2012/704 | ROM | FS of Σ-protocols is simulation-sound and weakly simulation-extractable (rewinding; quasi-unique responses) | proven (Σ only; hypotheses from memory) |
| Unruh, "Non-interactive Zero-knowledge Proofs in the Quantum Random Oracle Model", EUROCRYPT 2015, eprint 2014/587 | QROM | the Unruh transform (not FS) gives online-extractable, simulation-sound NIZK PoK from Σ-protocols | proven (Σ only) |
| Unruh, "Post-Quantum Security of Fiat–Shamir", ASIACRYPT 2017, eprint 2017/398 | QROM | FS is ZK and simulation-sound; **if** FS is extractable, then (strongly) simulation-sound extractable (Thms 24/25) | proven (conditional) |
| Don–Fehr–Majenz–Schaffner, CRYPTO 2019 (arXiv 1902.07556); Liu–Zhandry, CRYPTO 2019 (eprint 2019/262) | QROM | FS of Σ-protocols keeps soundness and PoK with `O(q²)` loss; DFMS19 Thm 22: sEUF-CMA of FS signatures | proven (Σ only) |
| Don–Fehr–Majenz, "The Measure-and-Reprogram Technique 2.0", CRYPTO 2020 (arXiv 2003.05207) | QROM | Thm 23 states **(s)UF-CMA** of multi-round FS signatures. Simulation-sound extractability of FS for a constant-round public-coin **interactive proof** (quantum PoK, HVZK, unpredictable commitments) appears only in a **proof sketch** that defers to Unruh 2017, with a measure-and-reprogram (rewinding-type) extractor and an `O(q^{2n})` loss for `n` rounds; **not** IOPs with Merkle commitments | sketch only |
| Grilo–Hövelmanns–Hülsing–Majenz, "Tight Adaptive Reprogramming in the QROM", ASIACRYPT 2021 (arXiv 2010.15103) | QROM | adaptive reprogramming of a **uniform random function**: `R` reprogrammings at points drawn with maximal probability `p_max` are noticed with advantage `≈ 1.5·R·√(q_H·p_max)` (linear in `R`); HVZK + UF-CMA0 ⇒ UF-CMA for FS signatures | proven; the tool §5.2 uses for the simulator (model gap: our oracle is a duplex over a permutation) |
| Don–Fehr–Majenz–Schaffner, "Online-Extractability in the Quantum Random-Oracle Model", EUROCRYPT 2022 (arXiv 2103.03085) | QROM | straight-line extraction of RO inputs (compressed oracle); commit-and-open Σ, FO | proven; no SE result |
| Ganesh–Khoshakhlagh–Kohlweiss–Nitulescu–Zając, "What Makes Fiat–Shamir zkSNARKs (Updatable SRS) Simulation Extractable?", SCN 2022, eprint 2021/511 | ROM + updatable SRS | Plonk, Sonic, Marlin are SE / signatures of knowledge from trapdoor-less ZK, (rewinding) KS and unique responses | proven (pairing-based only; transparent variants conjectured) |
| Ganesh–Orlandi–Pancholi–Takahashi–Tschudi, EUROCRYPT 2022 (eprint 2021/1393); JoC 2025 (eprint 2023/147) | AGM; then ROM | Bulletproofs are SE; generic chain for multi-round public-coin FS proofs | proven (discrete-log based) |
| Dao–Grubbs, "Spartan and Bulletproofs are Simulation-Extractable (for Free!)", EUROCRYPT 2023, eprint 2023/494 | ROM | as titled, from discrete log | proven |
| Kohlweiss–Pancholi–Takahashi, TCC 2023, eprint 2023/1067; Faonio–Fiore–Kohlweiss–Russo–Zając, TCC 2023, eprint 2023/569; Faonio–Fiore–Russo, CCS 2024, eprint 2024/721 | ROM (+ AGM) | PIOP + polynomial commitment ⇒ SE, instantiated with **KZG only**. FFKRZ23 names FRI an open problem ("we believe … FRI … readily possesses the necessary properties, which would imply the simulation extractability of STARKs"). FFR24 fn. 8: **Marlin compiled with a FRI-based polynomial commitment** is provably not strongly SE, but could be weakly SE (a statement about that compilation, not about STARKs in general) | proven (KZG); FRI: folklore; strong SE: refuted for FRI-based Marlin |
| **Chiesa–Fenzi, "zkSNARKs in the ROM with Unconditional UC-Security", TCC 2024, eprint 2024/724 (CF24)** | **ROM** (global, restricted-programmable, observable) | Micali **and BCS** are UC-secure against query-bounded adversaries. For BCS: an **HVZK** IOP gives "UC-friendly ZK", error `t_P·((t_q+t_p)/2^s + ε_MT^{UC-Hid}) + ε_IOP^{ZK}` with **salted Merkle** commitments (salt `s`); a **state-restoration knowledge-sound** IOP gives "UC-friendly KS" with a **straight-line** extractor that works while the adversary sees simulated proofs, error `t_V·ε_IOP^{SR} + ε_MT^{UC-Ext}` (Lemmas 9.9, 9.12 as restated by Atapoor et al.). No unique-response property needed. Weak vs strong freshness: the restatement's game is weak (`x ∉ Q_x`), the slides show `(x, π) ∉ Q` | proven (read via slides and restatement) |
| Atapoor–Delpech de Saint Guilhem–Al Kindi, "STARK-based Signatures from the RPO Permutation", IACR CiC 2026, eprint 2024/1553 | ROM | applies CF24 to **DEEP-ALI + FRI** (RBR KS from the ethSTARK analysis [Sta21]); proves an **HVZK lemma** for their randomised DEEP-ALI + FRI IOP; UC-friendly ZK and KS, EUF-CMA signature | proven; **the closest published result for a FRI STARK** |
| Chiesa–Yogev, *Building Cryptographic Proofs from Hash Functions* (book, 2024; PDF of 2026-03-25) | ROM | adaptive ZK of BCS (Thm 26.2.1) with salted Merkle and **salted FS queries**; the simulator programs one point per round; straight-line state-restoration KS gives a straight-line NARG extractor. QROM explicitly "not discussed"; no SE / UC | proven |
| Chiesa–Dall'Agnol–Di–Guan–Spooner, "Quantum Rewinding for IOP-Based Succinct Arguments", TCC 2025, eprint 2025/947 | standard model, interactive | post-quantum security of *interactive* Kilian/BCS with collapse-binding commitments; no ZK / SE (arXiv v2 withdrawn over an error, eprint revision supersedes) | proven; not about NARGs |
| Abdolmaleki–Campanelli–Dao–Khoshakhlagh, PKC 2026, eprint 2025/2037 | — | SE SNARK ⇒ SE PCD | abstract only |

**Status as of November 2026.** In the ROM, (weak, UC-style) SE of BCS-compiled arguments from
HVZK + state-restoration KS with salted Merkle commitments is **proven** (CF24). It has been
applied to a DEEP-ALI + FRI STARK (Atapoor et al.). In the QROM, **no published result** gives
SE or UC security of BCS / Micali. Published QROM results cover:

- soundness and non-adaptive KS of BCS (CMS19);
- adaptive, straight-line KS of BCS (Chiesa–Di–Hu–Zheng);
- for *interactive proofs* without Merkle commitments, a proof sketch of SE of FS (DFM20,
  deferring to Unruh 2017).

Combining adaptive QROM KS with QROM reprogramming (GHHM21) into QROM SE of BCS is folklore:
no paper does it. §5.2 writes that combination down. "FRI STARKs are SE" in general is an open problem (FFKRZ23).
*Strong* SE is refuted for at least one FRI-based compilation (Marlin with a FRI-based PCS,
FFR24). krado must not rely on strong SE and does not need to (§3.4).

### 4.3 Known attacks and implementation failures

- **Frozen Heart** (Trail of Bits, April 2022): weak Fiat–Shamir (statement not hashed) in
  Girault, Bulletproofs and PlonK implementations (zk-paillier, ING zkrp, ckb-zkp, Adjoint
  bulletproofs, Dusk plonk, snarkjs, gnark). No STARK or FRI implementation was named.
- **Dao–Miller–Wright–Grubbs, "Weak Fiat–Shamir Attacks on Modern Proof Systems"**, IEEE S&P
  2023, eprint 2023/691: 36 of 75+ repositories used weak FS across 12 proof systems. They gave
  attacks on Bulletproofs, Plonk, Spartan and Wesolowski's VDF, including unlimited minting on
  the Dusk testnet. No STARK or FRI implementation is in their Table I.
- **Khovratovich–Rothblum–Soukhanov, "How to Prove False Statements: Practical Attacks on
  Fiat–Shamir"**, CRYPTO 2025, eprint 2025/118. For every FS hash there is a GKR-based
  instance that is not adaptively sound: a circuit that evaluates the FS hash itself. It has
  not been shown for FRI STARKs. **Fenzi**, eprint 2026/1838 (preprint), extends it to
  "generated" statements (Spartan, Aurora): the attack works when the first challenge is
  derived from the generating program. The mitigation is to derive the first challenge from
  the **generated statement** itself, i.e. the concrete public inputs the verifier checks. krado
  does this: every public value is absorbed before the first challenge (C1). The commit-first structure means a trace would have to
  contain a hash of its own Merkle root. That this blocks the attack for STARKs is a heuristic,
  not a theorem. Recursive verifiers that compute the FS hash in-circuit are exactly the
  setting of these attacks; this belongs to Q17.
- **Arnon–Yogev, "XFS"**, CRYPTO 2025, eprint 2025/329: an FS variant with proof of work,
  secure against diagonalisation in a relativised ROM. It is a possible future hardening, not
  needed for Q3.
- **Zcash-style malleability.** BCTV14, Groth16 and Halo 2 proofs are malleable (Groth16 proofs
  are re-randomisable), and the Zcash protocol specification relies only on knowledge
  soundness. Zcash therefore binds each transaction with **signatures over the SIGHASH**:
  - Sprout: an ephemeral `joinSplitPubKey` and `joinSplitSig`, with
    `h_sig = hash(randomSeed, nullifiers, joinSplitPubKey)` and
    `h_i = PRF^pk_{a_sk}(i, h_sig)` enforced in the statement (§4.11);
  - Sapling: the `bindingSig` (§4.13);
  - Sapling and Orchard: `spendAuthSig` under the re-randomised key `rk`, a public input of
    the Spend statement (§4.15).

  The ZIP-244 txid excludes proofs and signatures, like krado's `txid`/`wtxid` split. The 2018
  BCTV14 counterfeiting bug (CVE-2019-7167) was a soundness bug in the setup parameters, not
  malleability. **Groth16 unbound public inputs:** a circom public signal used in no
  constraint is optimised away and left unbound, which allowed front-running (e.g. Tornado
  Cash relayer and recipient fields). Circom's fix is to square the signal. FS STARKs bind
  public values through the transcript instead (§3.2).
- **Plonky3's own transcript history.** The Least Authority audit (November 2024) found that the
  challenger started empty and public values and `degree_bits` were not absorbed (partially
  fixed: public values and trace degree; config, AIR, PCS and fields left to a domain
  separator). It also found the final polynomial not absorbed before the query indices (fixed)
  and `DuplexChallenger` emitting capacity elements (fixed, PR #532). Advisories:
  - GHSA-vrmm-4mm5-38vm (2025-01, high): opened values not observed (fixed, PR #627);
  - GHSA-m23j-cj9m-ppg9: FRI size checks;
  - GHSA-f69f-5fx9-w9r9: lower-degree polynomials rolled in without randomness and no
    final-degree check;
  - GHSA-3g92-f9ch-qjcm (2026-04): `PaddingFreeSponge` is not collision resistant for
    variable-length inputs;
  - GHSA-vj64-rjf3-w3v7 / CVE-2026-46654 (2026-05): `MultiField32Challenger` aliasing, which is
    not the challenger krado uses.

  SP1 advisories show the same class in recursion: a cumulative sum and evaluation claims not
  observed, and trace-shape and preprocessed metadata not bound (GHSA-63x8-x938-vx33). The
  vendored 0.9.0-rc.2 `fs` transcript addresses the uni-STARK and PCS items structurally: a
  seed from the pattern and shape, public values, claimed evaluations and the final polynomial
  all absorbed (§3.2). krado's protocol hashes are length-bound (D64), and Merkle leaves are
  fixed-length rows.
- **Zero knowledge of small-field STARKs is delicate.** Haböck–Al Kindi (eprint 2024/1037)
  show this, especially for quotient splitting. RISC Zero's advisory GHSA-5xgj-pmjj-gw49 (2024)
  states that its zkVM was not provably ZK. C2 depends on this property, and krado's privacy
  already does.
- **Proximity gaps.** Up-to-capacity conjectures are false: Diamond–Gruen (eprint 2025/2010)
  and Crites–Stewart (eprint 2025/2046). Ben-Sasson–Carmon–Haböck–Kopparty–Saraf (eprint
  2025/2055) improve the proven counts. This affects parameters, not Q3. krado uses
  unique-decoding / Johnson bounds only (D6, D44).

## 5. Analysis

### 5.1 Which notion is needed

Let `x = (pool_id, root, nf, cm_out, fee, txid)` be the statement of a mempool transaction and
`π` its proof. A mauler outputs `(x*, π*)`. By §3.4, `x* ≠ x` whenever the transaction
changed. The victim's own witness `w` satisfies `x*` whenever `x*` agrees with `x` except in
`txid`, because `txid` is in no constraint. So `x* ∈ L(R)`, and the needed guarantee is that
*producing* `π*` requires *knowing* some witness for `x*`. Every such witness contains a `sk`
whose nullifier key opens `nf[0]` (or a Poseidon2 collision or preimage), which the attacker
does not have. The adversary has seen honest proofs (of `x` and of others), so this is weak SE
over true statements (tSE). Plain KS is not enough on its own: KS says nothing about an
adversary that holds honest proofs, whose randomness and oracle queries are not its own.

Binding `txid` makes the proof a **signature of knowledge over the transaction**
(Chase–Lysyanskaya 2006): weak SE of `Π` over statements `(x', m)` with `m = txid`. 04 §4.2
already states this. Making the message a *public input* does not reduce the needed notion to
KS. What it does is remove the need for *strong* SE and for any extra signature.

### 5.2 Weak SE from KS + ZK ("oracle splicing")

**Model.** The Poseidon2 duplex challenger is modelled as a **programmable prefix random
oracle** `O`: each challenge is `O` applied to the whole transcript prefix, starting from the
seed. The Merkle hash is modelled as a random oracle (in the QROM: with superposition access).
Both are heuristics for a public permutation with inverse queries (§4.1, third caveat).

**Proposition (sketch).** Let `Π` be a BCS / Fiat–Shamir compiled argument in which

- **C1** every verifier challenge, and every grinding check, is derived by an oracle call whose
  input contains the full statement `x`, i.e. the statement is absorbed before the first
  challenge (§3.2);
- **C2** `Π` is ZK with a simulator `S` that, to simulate a proof of `x_i`:
  - (a) computes every Merkle commitment *honestly* with the real oracle. It does not program
    the commitment hash; it commits to the simulated IOP answers at the queried positions and
    to fresh-salted fillers elsewhere.
  - (b) programs `O` only at challenge points of that proof. Each such point's input contains
    `x_i` and a commitment root whose min-entropy is at least `k` bits, given everything the
    adversary has seen.
- **C3** `Π` is **adaptively** knowledge sound in the (Q)ROM with error `ε_KS(q)`. The adversary
  chooses the statement together with the proof.

Then, for every (quantum) adversary `A` that sees `m` honest proofs of true statements, with
`R` reprogrammed points in total, and makes `q` oracle queries,

```
Adv_wSE(A) ≤ m · ε_ZK + ε_reprog + ε_KS(q + q_S),     ε_reprog ≈ 1.5 · R · √(q · 2^{−k})
```

where:

- `ε_ZK` is the IOP's HVZK distance plus the salted-commitment hiding term, per proof;
- `q_S` counts the oracle queries the simulations make (including `m · 2^20` expected for the
  grind, below);
- `ε_reprog` is the adaptive reprogramming bound of Grilo–Hövelmanns–Hülsing–Majenz (2021,
  §4), `1.5·R·√(q·p_max)` with `p_max = 2^{−k}`, which is **linear in `R`**.

**Size of `k`.** The first challenge point contains the trace root, and every later point
(prefix oracle) contains it too. Taking `k` from a single 5-element salt (155 bits) would give
a weak term (≈ 2^{−10} for `q = 2^{64}` and `R ≈ 2^{12}` reprogrammings in total). The right
quantity is the min-entropy of the committed root. It is a Merkle root over `2N·8` leaves, each
with an independent 155-bit salt, and in the random-oracle model the root is uniform up to the
digest size. Its min-entropy is therefore ≈ `min(372 bits (12-element digest), total salt
entropy)` = 372 bits, minus collision terms. With `q ≤ 2^{64}` this gives
`ε_reprog ≈ 1.5 · R · 2^{−154}`.

**The grinding simulator.** V1 transaction proofs have no OOD, batch or commit-phase grinding
(0 bits) and one **20-bit query grind** before the query indices. Let `S0` be the sponge state
after the final polynomial. The simulator fixes the query indices in advance (from the IOP
simulator), then:

1. runs the honest grind against the **real** oracle: it tries `w` until `(S0 ‖ w)` passes the
   20-bit check;
2. reprograms **only** the passing point `(S0 ‖ w)` so that the squeeze after it yields the
   pre-chosen query indices, keeping the 20 check bits as they are.

So the grind adds one reprogrammed point per proof and ≈ 2^20 forwarded queries, both counted
above. `S0` contains `x_i` and the roots, so the point is in the class of C2b.

*Proof idea.* Build `A'` against plain adaptive KS, *without any witness*.

1. `A'` runs `A` and answers its requests for honest proofs with simulated proofs of `x_i`.
2. It answers `A`'s oracle queries with `O'`, which equals `O` except on the finite *classical*
   set `Σ` of points that `S` programmed. In the QROM, `A'` implements `O'` coherently, using
   its own superposition queries to `O` and a classical lookup table for `Σ`.
3. `A`'s view changes from real to simulated proofs only by the ZK and reprogramming terms.

When `A` outputs `(x*, π*)` with `x* ∉ {x_i}`, the verifier's queries on `(x*, π*)` are of two
kinds:

- challenge and grinding points, whose inputs contain `x*` and hence are not in `Σ` (C1, C2b);
- Merkle-path and leaf points, which `S` never programs (C2a).

So `V^{O'}(x*, π*) = V^{O}(x*, π*)`. `A'` therefore outputs an accepting proof *with respect to
the real oracle*, for a statement it chose and never received a proof of. Adaptive KS (C3)
extracts a witness from `A'`. Since `A'` holds no witness, the witness must contain a `sk`
opening `nf[0]`, or a Poseidon2 collision or preimage. Extracting one contradicts preimage
resistance, because the honest statements reveal only hash outputs of `sk` (`nf`, `cm`). ∎

Remarks.

- Only *new statements* are covered. This argument fails for strong SE: `x* = x_i` would put
  the verifier on programmed points. §3.4 shows that weak SE is enough for krado.
- **C2a.** If `A` reuses an honest proof's commitment root, its proof for `x*` must open that
  tree at *fresh* query positions, because its challenges differ by C1. The leaves there are
  fillers hashed with fresh 155-bit salts, whose preimages `A` cannot find. Simulation
  therefore needs no programming of the commitment hash.
- **Adaptivity is essential.** `A'` picks `x*` at the end. CMS19's KS of BCS is non-adaptive and
  does not suffice; the adaptive straight-line result is Chiesa–Di–Hu–Zheng (2025/2166), from
  post-quantum state-restoration security, which classical RBR KS implies (§4.1).
- **No rewinding.** This is the non-rewinding analogue of Faust–Kohlweiss–Marson–Venturi (2012).
  It works in the QROM because `A'` only *forwards* queries, so all quantum difficulty sits in
  C3. In the ROM, CF24 proves a stronger (UC) form with a straight-line extractor under the
  same structural conditions.
- **The root replaces an FS salt.** Chiesa–Yogev (Thm 26.2.1) get the entropy of programmed
  points from an explicit *FS salt*; here it comes from the salted root, as computed above. An
  external reviewer should check this step most carefully, together with the prefix-oracle
  model of the duplex challenger.

### 5.3 Application to the transaction proof

- **C1** holds by the code (§3.2), and it is now pinned by tests (§7.3): every public-value
  element is bound, and the transcript order and seed are pinned.
- **C2** needs the HVZK property in the form the simulator uses. *Open item (ZK precondition):*
  show that Plonky3's hiding uni-STARK, as configured (randomizer `R` in the quotient
  commitment, D44), satisfies the HVZK lemma of Atapoor–Delpech de Saint Guilhem–Al Kindi for
  randomised DEEP-ALI + FRI. Each ingredient must be mapped to Plonky3's mechanism:
  - randomised witness polynomials: the ZK trace extension;
  - quotient randomisers: the quotient chunks and `R`;
  - the DEEP mask: `R` opened at `zeta`;
  - salted leaves: 5-element salts.

  krado's privacy relies on the same property (Haböck–Al Kindi, eprint 2024/1037;
  `docs/benchmarks/single-commitment.md`; `docs/reviews/plonky3-single-commitment.md`), but no
  proof in this form exists yet.
- **C3** is adaptive QROM KS of the exact protocol, which "no theft" (08 §8.2) also needs.
  - Adaptive QROM KS of BCS from state-restoration security: Chiesa–Di–Hu–Zheng (abstract read
    only).
  - The RBR KS input for the exact AIR + DEEP-ALI + FRI protocol is not proven: powers-of-`α`
    batching costs a factor `t` in BGKTTZ23, and the 20-bit query grind is not analysed.
- **Model gap.** GHHM21 reprograms a uniform random function, whereas krado's challenger is a
  duplex over a public permutation with inverse queries.
  - Alagic–Carolan–Majenz–Tokat (FOCS 2025) prove quantum indifferentiability of the *sponge*,
    with a loose bound of `O(poly(q)·2^{−min(r,c)/4})`, ≈ `2^{−93}·poly(q)` here; the duplex is
    not covered.
  - Chiesa–Orrù's duplex FS result is classical.
  - Quantum security of `TruncatedPermutation` Merkle compression with inverse queries is not
    covered (`circuit-params.md`).

**Consequence:** for transactions, Q3 is reduced to the explicit assumption **A-Q3**: adaptive
QROM KS and QROM ZK of the hiding uni-STARK, with the duplex as a programmable prefix random
oracle. A-Q3 overlaps with what "no theft" and privacy already need, but it is not proven in
full. Mainnet stays gated on its external check.

### 5.4 Application to epoch proofs

Epoch node proofs are **not** zero-knowledge today (04 §4.1, §4.5.5: no salts, no
randomisation).

- **Without ZK there is no reduction.** The earlier draft argued "weak SE of the outer proof
  from KS without ZK, the reduction playing the honest provers". That is wrong. A reduction
  that plays the honest provers holds `t` and every child, so extracting a witness from it
  shows nothing about the mauler. Simulating `C_E` without `t` needs ZK.
- **The open case.** A relayer that sees a published `C_E` (gossip, pending pool) but does not
  hold the `T_E` root `t` mauls the **chain position's `pd`**, the last entry of the positional
  list. That changes `Y`, so the statement is new. Its share of the payout is
  `U_CHAIN / U(n)`:
  - at `n = 1`, `U(1) = U_LEAF + U_INNER + U_CHAIN = 2 + 5 + 5 = 12`, so 5/12;
  - it falls fast with `n` (`U(n) ≈ 7n`).

  Mauling a task or upper position's `pd` additionally needs a new `t'`, i.e. mauling inside
  the recursion (Q17).
- **Owner decision (2026-11-13): make the chain proofs hiding.** `B_0`, `C_E` and their
  recursive levels become zero-knowledge batch STARKs (salted MMCS plus randomisation). §5.2
  then applies to the outer proof exactly as to transactions: C1 holds (§3.3, tests), and the
  extracted witness `(prev, t', pd')` of a mauled `C'_E` contains a valid `T_E` root proof
  `t'`. A mauler without `t` must therefore have re-proven `T_E`, or must break KS of the
  recursion (Q17). This matches the intended rule of 04 §4.5.7: the chain position is
  contestable only by holders of `t`. This was a **planned change** (§9).
- **Replaced by D145 (2026-11-13).** Hiding was measured far over budget (§10). Instead the
  chain position is removed: the chain step's units go to the root position and the chain
  statement's `Y` reuses the root's `pd` (§10.1). A relayer that re-points the chain step's
  `pd` in `C_E` gets a statement that no positional list matches, so the open case above has
  no payoff. Every other `pd` change needs a new `t'` (Q17).
- **Inner levels are Q17.** Concluding "its creator re-proved that node" from "a valid node
  proof for a new statement exists" needs extraction applied recursively through in-circuit
  verifiers that use concrete Poseidon2. No (Q)ROM theorem covers this (08 §8.6 Q17).
- **Damage bound.** A successful epoch mauler redirects aggregator rewards only: at most
  `payout_i`, i.e. 1% of emission plus 25% of the fees of one epoch, minus the inclusion share.
  It cannot change the state, supply or users' funds (`R`, `A_E`, live native validation,
  08 §8.5 item 5).

### 5.5 Would a cheap binding mechanism close the gap regardless?

| mechanism | effect on the needed notion | cost | verdict |
|---|---|---|---|
| digest of all transaction fields as a public input | **already done**: `txid` | — | keep |
| `txid` / sighash in the transcript | already absorbed as a public value before `alpha` | — | keep |
| make `txid` take part in a constraint (circom's "square the public input" fix for Groth16 front-running, e.g. Tornado Cash recipient and relayer fields) | none. That fix exists because a Groth16 public input with zero coefficients is unbound; Plonky3 absorbs every public value whether or not a constraint reads it | a few cells | not needed; a test guards it instead (§7.3) |
| PRF tag `τ = H(DS_TXBIND, sk_0 ‖ txid)` as an extra public input (as Zcash Sprout `h_i = PRF^pk_{a_sk}(i, h_sig)`) | the mauled statement then needs a *fresh* `τ'` the attacker cannot compute. The argument still needs KS with honest proofs present, i.e. the §5.2 reduction (ZK to remove the proofs, KS to extract), so it removes no assumption | +32 B per transaction **permanently on chain** (+18% on a 179-byte 2→2), +1 in-circuit sponge call per transaction, +8 public elements | reject |
| one-time or PQ signature over `txid` with its key bound in the statement (Zcash Sprout `joinSplitSig`; Sapling `bindingSig`, `spendAuthSig`) | Zcash needs this because Groth16 proofs are re-randomisable (not strongly SE). Here the key binding again rests on the proof's weak SE, so nothing is gained | ML-DSA-44: 2 420 B signature + 1 312 B key; SLH-DSA-128s: 7 856 B (FIPS 204/205) | reject |
| krado-specific transcript label (`"krado/v1/tx"` in the seed) | no effect on SE of the fixed relation. It would separate other protocols that share Plonky3's shape, but `pool_id` and the labelled `txid` already do | patching the vendored transcript seed would change every verifier key | not needed |
| epoch: bind payee and claim data | **already done**: `Y`, `n`, `E` in the chain statement, and in-circuit constraints | — | keep |

**Cost of "one more public-input digest".** In the transaction proof a public value costs no
trace column and only sponge absorptions (11 elements for `txid`): essentially free. In an
epoch node proof, every statement element costs ≈ 5 KB of proof (04 §4.5.5). That is why the
`pd` of a position is bound only through `Y`. No new element is proposed.

## 6. Recommendation (as decided, 2026-11-13)

**Q3 is reduced to an explicit assumption, and the transaction format is unchanged.**

- Transactions need **weak (true-)simulation-extractability**. By §5.2 it reduces to **A-Q3**:
  adaptive QROM knowledge soundness and QROM zero knowledge of the Plonky3 hiding uni-STARK,
  with the Poseidon2 duplex modelled as a programmable prefix random oracle. Conditions C1–C2
  hold in the code and are pinned by tests (§7.3). Open sub-items:
  - the HVZK lemma for Plonky3's hiding uni-STARK (§5.3);
  - RBR KS of the exact protocol (powers-of-`α` batching, grinding);
  - the duplex / permutation model gap.

  **Mainnet stays gated** on an external check of A-Q3 and of the §5.2 reduction.
- Epoch proofs: the chain proofs were to become hiding (§9), so that §5.2 would cover the outer
  proof. That was measured far over budget (§10) and replaced by D145: the chain step has no
  payee position, so redirecting a payout needs a new transition root, and Q17 applies. The
  impact of a failure is limited to aggregator rewards.

What would widen the assumption or invalidate the reduction:

- the code stops satisfying C1 (the statement no longer absorbed before the first challenge, or
  a public value dropped);
- the simulator needs to program commitment hashes (a non-salted transaction proof, or a ZK
  scheme without hiding commitments);
- a proven counterexample to SE of FS-compiled IOP arguments with salted commitments.

## 7. Spec changes and code checks

### 7.1 Spec diff (first proposal, 2026-11-12; superseded)

The diff below is the proposal of the first review. The applied wording (D141, 2026-11-13)
differs in three ways:

- it states "Q3 reduced to an explicit assumption (A-Q3)" instead of "closed";
- it names adaptive QROM KS and QROM ZK, with the duplex modelled as a programmable prefix
  random oracle;
- it replaces the epoch sentence "follows from its knowledge soundness without zero knowledge"
  (wrong, §5.4) with the planned hiding of the chain proofs.

```diff
--- spec/04-circuit.md (4.1, Fiat–Shamir row)
-| Fiat–Shamir | The transcript MUST absorb **all** public inputs of the circuit (transaction: the whole statement incl. `txid`; epoch: …) before the first challenge. |
+| Fiat–Shamir | The transcript MUST absorb **all** public inputs of the circuit (transaction: the whole statement incl. `txid`; epoch: …) before the first challenge, after a seed that fixes the number of public values. The commitment hash MUST NOT need programming by the zero-knowledge simulator (salted leaves, 5-element salts). Both conditions are what reduces non-malleability to knowledge soundness and zero knowledge (08 §8.5, Q3). |

--- spec/04-circuit.md (4.2, after the constraints)
-`txid` and `pool_id` take part in no constraint; they are bound through the Fiat–Shamir transcript. Assuming simulation-extractability (08, Q3), the proof is a signature of knowledge of the witness over `txid`.
+`txid` and `pool_id` take part in no constraint; they are bound through the Fiat–Shamir transcript. The proof is a signature of knowledge of the witness over `txid`: this needs weak (true-)simulation-extractability, which follows from knowledge soundness and zero knowledge of the proof under the conditions of 4.1 (08 §8.5, `docs/design/q3-simulation-extractability.md`).

--- spec/04-circuit.md (4.5.4 Consequences; 4.5.6 last sentence)
-… (malleability of `C_E` itself is Q3, 08 §8.6). …
+… (malleability of `C_E` itself: weak simulation-extractability of the outer proof, which follows from its knowledge soundness without zero knowledge, 08 §8.5; below the outer level it rests on the recursion heuristic of Q17). …
-… and malleability of the root proof is Q3.
+… and malleability of the root proof is as for `C_E` (08 §8.5, Q17).

--- spec/08-security.md (8.2 table)
-| Proof cannot be moved to a modified transaction / redirected epoch reward | simulation-extractability (Q3); for epoch rewards additionally … |
+| Proof cannot be moved to a modified transaction / redirected epoch reward | `txid` (all transaction bytes) and the claim data (`E`, `n`, `Y`) are in the statement; weak simulation-extractability for new statements, reduced to knowledge soundness + zero knowledge of the transaction proof (8.5); for epoch rewards knowledge soundness of the chain proof, the recursion heuristic (Q17), and the binding of every payee position's `pd` by `Y` (04 §4.5.7: …) | as "no theft" | as "no theft" (QROM KS, 04 §4.1) |

--- spec/08-security.md (8.5, "Why simulation-extractability matters (Q3)")
+**Resolution (D141).** Every transaction byte is in `txid` and every claim field in the chain statement, and the transcript absorbs the statement before the first challenge, so a modified transaction or claim is a *new statement*. The needed property is weak (true-)simulation-extractability: no accepting proof for a new statement without a witness, even given honest proofs; strong SE is not needed (another proof of the same transaction changes only `wtxid`). For a Fiat–Shamir-compiled argument whose challenges all hash the statement and whose zero-knowledge simulator programs only challenge points carrying a salted commitment, weak SE reduces to knowledge soundness and zero knowledge, in the QROM too: the reduction forwards the adversary's queries and never rewinds (`docs/design/q3-simulation-extractability.md` §5.2). Transaction proofs therefore need no assumption beyond "no theft" and privacy; epoch proofs need knowledge soundness of the outer proof and, below it, Q17. The reduction is to be checked by the external audit.

--- spec/08-security.md (8.6)
-| Q3 | Simulation-extractability in the QROM of the exact STARK + Fiat–Shamir used, for transaction **and** epoch proofs | **blocking for mainnet**: literature review, otherwise add a binding mechanism |
+| Q3 | ~~Simulation-extractability of transaction and epoch proofs~~ | closed (D141): reduced to knowledge soundness + zero knowledge (8.5); remaining: external check of the reduction (audit), QROM knowledge soundness of the STARK (shared with "no theft"), epoch recursion (Q17) |

--- spec/README.md (decision log)
+| D141 | **Q3 resolved by reduction, no format change** (08 §8.5, §8.6; 04 §4.1–4.2, 4.5.4, 4.5.6). Every transaction byte is bound by `txid`, every claim field by the chain statement, and both are absorbed before the first challenge, so mauling means proving a new statement. The needed notion is weak (true-)simulation-extractability; it follows from knowledge soundness and zero knowledge (oracle-splicing argument, `docs/design/q3-simulation-extractability.md`), so transactions need no new assumption; epoch proofs rest on the outer proof's knowledge soundness and Q17. Rejected: a PRF tag of `txid` (+32 B per transaction, removes no assumption), a signature over `txid` (kilobytes, same), a krado transcript label (key change, no effect). To be checked by the external audit. | 2026-11-?? |
```

### 7.2 Roadmap wording

Applied: README roadmap step 7 reads "independent review of the Q3 reduction (D141)".

### 7.3 Code checks (status after commit historical-commit-005 and later)

1. **Transaction transcript order** (C1). **Done.**
   - `kd-circuit` `stark::tests::every_public_value_element_is_bound`: every one of the 62
     (2→2) and 110 (8→2) public values, changed by +1, makes the proof fail. For `pool_id` and
     `txid`, which no constraint reads, only the transcript binds them.
   - `stark::tests::transcript_seed_and_order_are_pinned`: the steps before the first challenge
     are exactly trace commitment, then `public_values` with `Length::Fixed(pv::len)`; the
     pattern hash and the first squeeze after seeding are pinned for both shapes.
2. **Epoch transcript** (C1, batch-STARK). **Done.** `kd-epoch` `tests/verifier.rs` changes
   each of the 56 statement elements of `B_0` and `C_1` in the attached statement *and* in the
   expected statement together. The proof must then be rejected by the STARK, not by the
   attached-statement comparison.
3. **In-circuit transcript** of a batch child absorbs the child's public-value targets, and the
   parent's constraints read *the same* targets (`recursion/src/verifier/batch_stark.rs`
   ≈ 1238–1257, `ConsumedStatementTargets` in `recursion/src/backend/fri.rs`). **Open, no cheap
   test** (it needs new recursive proofs). It was in the scope of epoch-audit-1 ("child
   pinning", "`I_k` chaining") and should be re-checked explicitly as a Q17 item; unbound
   trace-shape and preprocessed metadata in recursion is a known failure class (SP1
   GHSA-63x8-x938-vx33).
4. **Hiding commitments** (C2a). **Partly tested:** the pin test checks that two proofs of one
   statement with different seeds have different trace commitments. The salt width is the
   type-level constant `SALT_ELEMS = 5`. A configuration change that drops the salts reopens Q3.
5. **`txid` coverage.** **Covered** by `kd-core` `tx_roundtrip_all_kinds`: decoding inverts the
   canonical encoding, so `Tx::encode`, which `ids::txid` hashes, contains every field.
6. **Canonical proof decoding** (re-encoding check, pinned `degree_bits`, zero-pinned unused
   grinding witnesses). **Covered** by the existing codec and verifier tests.

## 8. Owner decisions

*2026-11-12 (first review):*

- no transaction-format change;
- the PRF-tag binding is rejected;
- the tests of §7.3 are added;
- the argument goes to an independent review.

*2026-11-13 (after the independent review):*

- Q3 is "reduced to an explicit assumption" (A-Q3), not closed, and mainnet stays gated on an
  external check of it;
- the epoch chain proofs (`B_0`, `C_E` and their recursive levels) are to become hiding, so
  that §5.2 also applies to the outer epoch proof (planned, §9);
- the epoch part below the outer proof stays with Q17.

*2026-11-13 (after the measurement of §10), D145:*

- no hiding of epoch node proofs (option C of §10);
- the chain step's payoff is removed; the variant is chosen in §10.1.

## 9. Implementation note: hiding chain proofs (not adopted; measured in §10, replaced by D145)

**Goal.** The outer epoch proofs (`B_0`, `C_E`) must satisfy C2 of §5.2, as transaction proofs
do:

- salted (hiding) Merkle commitments;
- a randomised trace (the ZK extension);
- a randomisation polynomial;
- an HVZK simulator that programs only challenge points.

The owner's decision also covers "their recursive levels", i.e. the node relations the chain
proofs verify. The minimum for the outer argument is `B` and `C` themselves. Because `C`
verifies `prev` (a `B` or `C` proof) in-circuit, its child verifier must accept hiding chain
proofs in any case. Making `I_2 … I_24` and the leaves hiding as well additionally removes the
non-ZK leakage of `t` and of the children (§5.4). Whether that is worth its cost is a
measurement question, below. The transaction format is unchanged.

**What changes.**

- `kd-epoch/src/config.rs`:
  - `NodeMmcs` becomes `MerkleTreeHidingMmcs<…, SALT_ELEMS = 5>`, as `kd-circuit`'s `ValMmcs`;
  - `NodePcs` becomes `HidingFriPcs` with `RANDOM_CODEWORDS = 5`, with an RNG supplied by the
    prover (OS CSPRNG; seeded only in tests);
  - `NodeConfig` keeps the separate randomisation commitment. Vendored patch 0006 refuses the
    randomizer-in-quotient layout for batch STARKs, so the D44 single-commitment trick is not
    available here without a new patch.
- Possibly separate configurations for hiding and non-hiding relations, if only `B` / `C` (and
  the `T_E` root level) become hiding. The in-circuit verifier then needs the hiding variant
  only where its children are hiding.
- `vendor/plonky3-recursion`:
  - The artifact codec (patch 0003, `artifact::custom::KoalaBearD5W24Config`) is typed on
    today's non-hiding `NodeConfig`. A hiding artifact type is needed (salts in openings,
    randomisation commitment and openings), with the same canonical and bounded decoding rules.
  - The batch-STARK in-circuit verifier (`recursion/src/verifier/batch_stark.rs`) already
    branches on `config.is_zk()` and `SC::Pcs::ZK` (randomisation commitment, ZK degree shift).
    Patch 0001 already claims hiding-MMCS salts on D=1 tables for transaction proofs. Both
    paths must be exercised for batch children (`fri_recursion`, `prepared_recursion` shards,
    new tests).
  - A new vendored patch is needed if anything is missing.
- `kd-epoch`:
  - keygen and the pinned keys (`keys_v1.rs`, `VK_C`) are regenerated; every key changes;
  - the epoch parameter calculation (`docs/benchmarks/epoch-params.md`) gets the ZK terms;
  - the decoding limits change;
  - statement tests (§7.3 item 2) are rerun under the hiding layout;
  - a test checks that two proofs of one statement commit differently.
- Spec:
  - 04 §4.1 "Zero knowledge" row, §4.5.5 proof system (salts, randomisation, sizes);
  - 05 `MAX_EPOCH_PROOF_BYTES` if the sizes grow past it.

**How to measure the cost** (build server, one job at a time):

1. **Proof size.** Each query opening gains a 5-element salt per opened leaf per commitment,
   and the randomisation commitment adds openings. Prove `B_0` and `C_1` (and `I_k` and the
   leaves, if included) with the hiding configuration, and compare against the S4 sizes of
   04 §4.5.5: 1.55–1.57 MB against the 2 MB `MAX_EPOCH_PROOF_BYTES`, i.e. ≈ 400 KB of headroom.
   *(Since D191 step 2 / D192, Poseidon1 node proofs: 1 558 336 – 1 581 472 B, ≥ 20.9 % or
   ≈ 418 KB of headroom; `docs/benchmarks/epoch-params.md` "Poseidon1 node proofs".)*
2. **Profile capacity.** The ZK extension doubles the committed height, and the in-circuit
   verifier of a hiding child hashes salts and opens the randomisation commitment. Rerun keygen
   and compare ALU / Poseidon2 rows used against the fixed profiles. Today `C` uses 70% ALU and
   76% Poseidon2 rows, and `I_k` ≈ 734 500 of 1 048 576 ALU and 99 968 of 131 072 rows. If a
   profile overflows, the heights of a relation family change. *(Since D191 step 2 the table
   is Poseidon1 and `C` uses ≤ 72.3 % ALU and ≤ 78.3 % permutation rows; `epoch-params.md`.)*
3. **Prover time.** Single-thread prove time per node type: today ≈ 15 s for a leaf and ≈ 35 s
   for an inner node or a chain step. Update `U_LEAF`, `U_INNER`, `U_CHAIN` only if the ratios
   change (04 §4.5.7). *(Poseidon2 numbers; since D191 step 2 proving takes ×1.50 for a leaf and
   ×1.54–1.61 for `I02`, `B`, `C` at 16 threads, `epoch-params.md`.)*
4. **Verification time** of a chain proof for sync (05 §5.10).
5. **Soundness:** recompute the proven bits with the ZK layout (≥ 128 required).

## 10. Measurement of hiding node proofs (2026-11-13): stopped; owner chose option C (D145)

The §9 plan was prototyped on branch `epoch-zk`; the diff is in
`docs/benchmarks/epoch-aggregation-raw/epoch-zk-prototype.diff`. It does the following:

- the node configuration becomes the transaction proofs' hiding configuration:
  `MerkleTreeHidingMmcs` with 5 salts, `HidingFriPcs` with 5 random codewords, and a separate
  randomisation commitment;
- the vendored patch 0009 adds:
  - a hiding custom artifact type (`artifact::custom::hiding`);
  - `PreparedCircuitProver::set_proving_config`: preparation stays deterministic so the keys
    are reproducible, and proofs then use an OS-seeded configuration;
- slots verify hiding children in-circuit (salted path restoration, random-codeword openings);
- the statement table is padded to 512 rows, because `HidingFriPcs` needs
  `2·(5·points + queries)` = 350 mask rows per matrix at 165 queries.

With the test parameters the whole chain works:

- `kd-epoch` `tests/verifier.rs` proves `B_0` and `C_1` with hiding children verified in-circuit;
- both verify natively;
- the new 56-element statement-binding test passes;
- the only failure is the old pinned V1 keys, as expected.

**Measurements.** Build server, `epoch-tool bench --set v1 --levels 3 --reps 2 --threads 16`
(V1 node parameters, stand-in leaves), load average 6–12. Raw logs:
`epoch-aggregation-raw/epoch-zk-bench-{base,hiding-1worker,hiding-parallel}.log`.

| | today (non-hiding) | hiding, as vendored | hiding, pool lifted¹, inner ALU 2^19 |
|---|---|---|---|
| leaf (stand-in `L2`) prove | 4.1–4.8 s | **206.9 s (43×)** | 16.0 s (3.3×) |
| `I_2` prove | 10.4–11.5 s | — (ALU profile overflow) | 62.2 s (5.4×) |
| `B` / `C` prove | 10.6–11.0 s | — | — (keygen stopped at `I_3`) |
| `I_2` size: ALU ops / Poseidon2 rows | 708 251 / 94 358 | | 973 579 (+37 %) / 127 694 (+35 %, 97 % of 2^17) |
| `I_3` (verifies inner-profile children) | 734 555 / 99 968 | | **Poseidon2 overflow: needs 2^18** |
| inner profile needed | ALU 2^18, P2 2^17 | | ALU 2^19, P2 2^18 (and the ZK doubling of every committed height) |
| peak RSS while proving an inner node | ≈ 5.8 GB | | **12.4 GB** (keygen with `I_2` resident) |
| proof sizes | 1 556 656 – 1 565 776 B | | not reached |
| native verification | 0.09–0.18 s | | not reached |

¹ Upstream Plonky3-recursion proves *hiding* batch STARKs on a **single Rayon worker**
(`run_native_proof_in_pool`, TODO referring to Plonky3#2368: hiding randomness under Rayon is
not re-validated). For the third column that guard was disabled on the server, for measurement
only. Using it in production would need that re-validation and a new vendored patch.

**Further consequences.**

- **Proven soundness.** With the inner tables one level taller and the ZK doubling (committed
  degree 2^20 instead of 2^18), the project calculator (`refimpl/soundness/fri_soundness.py`,
  inner D65 shape) gives a LogUp term of **126.2–127.2 bits**, below the 128-bit requirement.
  It would have to be restored with a few bits of lookup grinding (`lookup_pow_bits` 2–4,
  cheap, not tested).
- **Proof size** was not reached, because keygen stopped at `I_3`. A rough estimate is
  +≈ 0.2–0.3 MB per proof: salts, randomisation-commitment openings, and one more Merkle level
  per path at the taller tables. That would put it at ≈ 1.8–1.9 MB against
  `MAX_EPOCH_PROOF_BYTES` = 2 MB.

**Whole-epoch estimate (option B below).** An epoch costs ≈ `n · leaf + (n − 1) · inner`. With
leaves ×3.3 and inner nodes ×5.4 (more once Poseidon2 is at 2^18), total proving grows
≈ **4.7×**, inner-node memory ≈ 2×, and the single-worker guard would have to go. This is far
above the "≈ 2× of an epoch" stop threshold.

**Options for the owner:**

- **A. Hide only the outer chain proofs `B` and `C`** (recommended if the reduction should
  cover the outer epoch proof).
  - Coverage: the cost is one chain step per epoch. `T_E` (leaves, `I_k`) stays non-hiding, as
    do its keys. The §5.2 argument then covers a mauled `C_E` under A-Q3, and the inner levels
    stay with Q17 as decided.
  - Cost: estimated ≈ 5× of one chain step, ≈ 11 s → ≈ 60 s at 16 threads (≈ 10+ minutes if the
    single-worker guard stays), ≈ 12 GB RAM for that step, once per epoch.
  - Work required:
    - a second node configuration: slot and node code generic over the configuration, since
      `C` verifies a hiding `prev` and a non-hiding `t`;
    - a chain profile (ALU 2^19, Poseidon2 2^18; `C` verifies a hiding `prev` of its own
      profile);
    - lookup grinding to keep 128 bits;
    - new `B` / `C` keys and `VK_C`;
    - regenerated vectors (`d65.json`, `m9.json` contain `VK_C`).
- **B. Hide every node proof (`T_E` included)**, which is what the prototype does.
  - Cost: ≈ 4.7× total epoch proving, ≈ 2× memory (≈ 12 GB per inner node), larger profiles,
    lookup grinding, and the upstream single-worker guard to resolve.
  - Not recommended.
- **C. No hiding; remove the payoff instead.**
  - The only case the reduction does not cover today is a relayer re-pointing the **chain
    position's** `pd` in a published `C_E`.
  - Fix: drop the chain position (`U_CHAIN` = 0, or credit the chain step to the root
    position's `pd` and require `C` to reuse it). Mauling the chain step then gains nothing;
    every other `pd` change needs a new `t'` (Q17).
  - Protocol change: the positional list and `P(n)` shrink by one, and so do the units. There
    is no proving cost.
- **D. Accept the gap as documented.** It is heuristic only; the exposed share is
  `U_CHAIN / U(n)`, 5/12 at `n = 1` and ≪ 1 % in normal epochs.

Nothing of the prototype is merged or applied. The prototype diff and the logs are kept in
`docs/benchmarks/epoch-aggregation-raw/` in case option A or B is reconsidered.

### 10.1 Decision: option C, chain step credited to the root position (D145)

The owner chose **option C** (2026-11-13). Of its two variants, the implemented one is:
**credit the chain step to the root position's `pd` and require `C` to reuse it, enforced
natively.** The rule (04 §4.5.4, §4.5.7):

- the chain step is not a payee position;
- `P(n) = Σ_{k=K}^{d} ⌈n / 2^(k−1)⌉ ≤ 127`, and the positional list ends with the root
  position `(d, 0)`;
- the verifier computes the chain statement's `Y = S12(DS_PAYEE, pd(d, 0) ‖ Y(d, 0))`, using
  the root's `pd` a second time;
- the root position is credited `U_INNER + U_CHAIN`.

Unchanged: `U(n)`, the constants, the split rule, `MAX_EPOCH_PAYEES = 128` (it is also the
payee-group bound inside the leaf relations) and the encodings. The circuits, statements, keys
and `VK_C` are also unchanged: `C` and `B` keep their `pd` witness, and the native rule pins it
to the root's `pd`.

**Why this variant.**

1. **It closes the named case completely.** A relayer that re-points the chain step's `pd` in
   a published `C_E` produces a statement with `Y' = S12(DS_PAYEE, pd' ‖ t.Y)`.
   - A list matches `Y'` only if its root digest is `t.Y`, which binds the root's `pd`.
   - Its root entry is therefore the original `pd`, so `pd' = pd` (barring an `S12`
     collision).
   - Every other `Y` needs a different root `t'`, which is Q17.

   `U_CHAIN = 0` closes it as well.
2. **The aggregators' incentives stay sensible.**
   - The epoch's total aggregator reward, `U(n)` and every other position's share are
     unchanged.
   - The chain step is still paid at its measured cost (D78 proportionality), to the party that
     performs it in practice: the root's prover holds the root and proves `C_E` next (06
     §6.10.5, "Assembly").
   - With `U_CHAIN = 0`, the chain step (≈ 35 core-seconds) would be unpaid. That is 5 of
     12 units of a one-leaf epoch, which is the typical empty epoch of the slow start, where the
     chain step is a large part of the cost (`docs/sims/` on branch `param-sim`, aggregator
     economics: a design-profile epoch at 0 tx/day costs 0.33 core-hours). Finishing an epoch
     would then rest on goodwill or on the payees' interest in the claim.
   - A third party can still prove `C_E`, since `C_{E−1}` is public and the overlay shares the
     root, but it gains nothing by doing so. Liveness is kept and no race over the chain step
     remains.
3. **It is the smaller and safer change.**
   - The native rule changes no circuit and no key.
   - Dropping `pd` from `C` (`Y = t.Y`) would have the same consensus effect, but it would
     regenerate the `B`/`C` keys, `VK_C` and every chain-proof fixture.
   - `U_CHAIN = 0` would still need one of the two, because a zero-unit chain entry left in the
     list would remain a free, maulable input. It would be harmless, but it would be an output
     that pays nothing.

**Cost.** One positional entry less per claim: 32 bytes of `EpochProof` and one payee output
of the coinbase (32 bytes plus the value's varint, permanently). There is no proving cost.

**Consequences.** The coinbase payee groups change, so chains with claims made under the old
rule do not validate. The devnet restarts from genesis (no network has launched). The vectors
`d65.json` and `m9.json` are regenerated. The Python references compute the new rule.

**What remains (A-Q3, Q17).**

- The outer proof is still not zero-knowledge, so §5.2 does not apply to it.
- A claimable mauled `C_E` must carry a statement whose `Y` a positional list matches. Other
  than the original, every such `Y` is the digest of a different transition root.
- Redirecting a payout therefore means producing a proof for a new root `t'` without proving
  it. That is mauling inside the recursion: Q17, as for the inner levels before.

## References

The full bibliographic data is in the tables of §4. Further references:

- Bernhard, Pereira, Warinschi, "How Not to Prove Yourself: Pitfalls of the Fiat–Shamir
  Heuristic and Applications to Helios", ASIACRYPT 2012 (weak vs strong FS).
- Chase, Lysyanskaya, "On Signatures of Knowledge", CRYPTO 2006.
- Dodis, Haralambiev, López-Alt, Wichs, "Efficient Public-Key Cryptography in the Presence of
  Key Leakage", ASIACRYPT 2010 (true-simulation extractability).
- Haböck, Al Kindi, "A Note on Adding Zero-Knowledge to STARKs", eprint 2024/1037.
- StarkWare, "ethSTARK Documentation", version 1.2, eprint 2021/582 [Sta21].
- Zcash Protocol Specification (§§4.11, 4.13, 4.15), ZIP-244.
- Least Authority, "Plonky3 Audit Report" for Polygon, November 2024; Plonky3 and SP1 GitHub
  security advisories as cited in §4.3.
- Repository: `spec/03-transactions.md` §3.5, `spec/04-circuit.md` §4.1–4.2 and §4.5,
  `spec/08-security.md` §8.2, §8.5, §8.6; `docs/benchmarks/circuit-params.md`,
  `docs/benchmarks/epoch-params.md`, `docs/benchmarks/single-commitment.md`;
  `docs/reviews/circuit-audit-2.md`, `docs/reviews/epoch-audit-1.md`,
  `docs/reviews/plonky3-single-commitment.md`.
