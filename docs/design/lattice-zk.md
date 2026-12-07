# Lattice-based zero-knowledge proofs for krado: an alternative to Q128 STARKs?

> Record: lattice transaction proofs were not adopted (`docs/benchmarks/lattice-tx.md`, `docs/state-of-project.md`); its Q128 figures predate D384–D396; current values: `spec/README.md` (D337–D396), `docs/benchmarks/q128.md` §9, `docs/benchmarks/epoch-q128.md` §7.

Status: **research note for an owner decision**, 2026-12-04. Nothing here changes
code, spec or consensus. Companion to `docs/design/pq128.md` (the 128-bit plan) and
`docs/benchmarks/q128.md` (measured Q128 costs).

Number labels used throughout: **[A]** measured or claimed by the authors of the cited paper or
repository; **[E]** our estimate (derivation given next to it); **[O]** ours, measured in this
repository. Papers were read from the IACR ePrint PDFs (fetched via web.archive.org, 2026-12-04);
repository metadata from the GitHub API on the same day.

## Summary

- **No lattice proof system can replace the Q128 transaction STARK today.** The best candidate,
  LaBRADOR (+ Greyhound), gives proofs of ≈ 50–80 KB **[A/E]** for a krado-sized statement, 12–20×
  smaller than Q128 (0.97–1.05 MB **[O]**), but it is not zero-knowledge as published, its
  parameters target 128-bit *classical* Core-SVP (≈ 116 bits quantum Core-SVP **[E]**), its
  Fiat–Shamir has no QROM analysis comparable to our STARK metric, the reference code has no
  licence and no audit, and KoalaBear/Poseidon1 statements must be emulated over another modulus.
- **Epoch folding (LatticeFold, LatticeFold+, Neo, Lova) is a research track, not a plan.**
  LatticeFold+ has no implementation; Neo has no 31-bit parameter set; Lova proofs are 16–45 MB.
- **Recommendation:** keep Q128 STARKs as the consensus plan; run one bounded experiment (§12):
  krado's tx relation in LaZer/LaBRADOR at quantum-128 parameters, measured against Q128.


## 1. Baseline and the question

What a lattice system has to beat (Q128 profile, `docs/benchmarks/q128.md:86-99`, all **[O]**):

| | 2→2 | 8→2 |
|---|---|---|
| proof size | 0.97 MB | 1.05 MB |
| prove, 8 threads, scalar / AVX-512 | 1.25 s / 0.28 s | 1.86 s / 0.52 s |
| verify, scalar / AVX-512 | 140 ms / 89 ms | 150 ms / 100 ms |
| peak RSS while proving | 97 MB | 189 MB |
| QROM soundness (`refimpl/soundness/fri_soundness.py`) | 128.27 bits | 128.28 bits |

Q128 proofs are ≈ 3× `WITNESS_MAX` (315 392 / 342 426 bytes). Q128 epoch proofs are only
projected (`docs/design/pq128.md` §2.3, **[E]**): 48–70 GB RSS per node proof, a 720-block epoch
≈ 1 h at 32 threads, node proofs 3.5–5 MB, 0.5–1 s to verify.

The statement (`docs/benchmarks/circuit-params.md`): an AIR of 81 columns over KoalaBear
(`p = 2^31 − 2^24 + 1`), 1 952 / 3 488 used rows, 5 rows per Poseidon1 permutation (width 24,
`x^3`, R_F = 8, R_P = 23; `spec/01-primitives.md:33`), so at most ≈ 390 / 700 permutations.
As an R1CS **[E]**: one permutation has 8·24 + 23 = 215 S-boxes, 2 multiplications each, the
linear layers are free: ≈ 430 constraints, ≈ 0.3 M constraints for 8→2 over `F_p`. A lattice
system whose native modulus is not `p` must emulate `F_p`: a product plus a reduction with a
31-bit range-checked quotient costs ≈ 30–40 constraints by bit decomposition, so ≈ 10^7 ≈ 2^23
constraints **[E]**. The two sizes, ≈ 2^18–2^19 native and 2^23 emulated, bracket every estimate below.

The question: does any lattice proof system give **(a)** smaller transaction proofs at 128-bit
quantum security, or **(b)** cheaper epoch aggregation than recursive Q128 STARKs, with
zero knowledge, no trusted setup and an implementation we could ship?


## 2. Comparison table

At the size of one krado transaction unless noted. Times are single-thread unless noted.

| system | assumption | quantum-128 met? | proof size | prove | verify | ZK | setup | recursion | code |
|---|---|---|---|---|---|---|---|---|---|
| **Q128 STARK** (ours) | hash (Poseidon1 sponge) | 128.27 bits QROM **[O]** | 0.97–1.05 MB **[O]** | 0.28–1.9 s @8 thr **[O]** | 89–150 ms **[O]** | yes (`HidingFriPcs`) | none | in-tree, heavy (§2.3 of pq128.md) | Rust, in tree |
| LaBRADOR | Module-SIS, `X^64+1`, q ≈ 2^32 | no: 128 classical Core-SVP ≈ 116 quantum **[E]** | 58 KB @2^20 R1CS **[A]**; 60–80 KB @2^23, q-128 params **[E]** | not published; seconds **[E]** | linear in statement | no, needs composition | none | proof is recursive internally; no PCD | C, no licence, last push 2025-02 |
| Greyhound (PCS + LaBRADOR) | Module-SIS | as LaBRADOR | 46 KB @N=2^26 **[A]** | commit 4.4 s + prove 2.0 s @2^26 **[A]** | 0.49 s @2^26 **[A]** | HVZK via LWE masking **[A]** | none | no | C, in LaZer (MIT) |
| LaZer (library) | MSIS/MLWE (LNP22 + LaBRADOR) | per instance, parameter script | ≈ 60 KB succinct **[A]** | 0.6 s / 1024 FALCON sigs **[A]** | — | yes for LNP22 layer | none | no | C + Python, MIT, active 2026-10 |
| LatticeFold | Module-SIS, 64-bit q | NTT-slot gap (Neo remark 2) **[A]** | folding step only | ≈ HyperNova **[A, est.]** | — | no | none | folding (IVC/PCD) | Rust (Nethermind), Apache-2.0, unaudited |
| LatticeFold+ | Module-SIS, 128-bit q | "128-bit conjectured" **[A]** | < 200 KB / fold **[A, est.]** | 5–10× LatticeFold **[A, est.]** | — | no | none | folding | none |
| Neo | Module-SIS over Goldilocks / M61 | ≈ 127–128 bits classical **[A]** | folding step only | not published | — | no | none | folding (CCS) | none public found |
| Lova | unstructured SIS, q = 2^64 | 128 (lattice-estimator) **[A]** | 16.6–18.2 MB IVC, 41.6–45.3 MB PCD **[A]** | 702–3 003 s @2^17–2^19 **[A]** | — | no | none | folding | Rust (lattirust), research |
| SLAP | Module-SIS (PowerRing-BASIS) | 128 classical **[A]** | 785 408 KB @2^30 (per Greyhound) **[A]** | — | polylog | no | not transparent (per Greyhound) | no | research |

Columns *proof size* and *prove* for the folding schemes are per fold step; a final SNARK
(LaBRADOR/Greyhound or a STARK) is still needed to compress the folded instance.


## 3. LaBRADOR (Beullens–Seiler, CRYPTO 2023, ePrint 2022/1341)

- **What it proves.** Knowledge of short vectors satisfying dot-product (quadratic) constraints over
  `R_q = Z_q[X]/(X^64 + 1)`; R1CS over `Z_{2^64+1}` and binary R1CS are reductions to it. Each
  round folds the witness into a much shorter one and the protocol recurses on itself, so the
  proof is `O(log log n)` rounds; the last witness is sent in clear.
- **Assumption and level.** Module-SIS for binding, Module-LWE nowhere (no hiding). Parameters are
  set by Core-SVP at 128 bits with the classical BDGL sieve exponent `0.292·β` (§6.1) **[A]**.
  Under the quantum exponent `0.265·β` the same β gives `128 · 0.265 / 0.292 ≈ 116` bits **[E]**:
  quantum-128 needs a block size ≈ 483 instead of ≈ 438, i.e. ≈ 10 % larger module ranks or norm
  slack, so proofs ≈ 10–20 % larger **[E]**. Soundness error of the interactive rounds is set by
  the challenge space (`|C| ≈ 2^128` per round) **[A]**; non-interactive security is Fiat–Shamir
  in the ROM, with no QROM reduction comparable to the `κ/3` term of our STARK metric.
- **Size.** Table 1: R1CS over `Z_{2^64+1}` of 2^10 / 2^15 / 2^20 constraints → 47 / 52 / 58 KB
  **[A]**, against Aurora 831 KB, Ligero 4 905 KB, Brakedown 10 230 KB at 2^20 **[A]**. Size grows
  ≈ 1 KB per doubling, so a krado tx at 2^19–2^23 constraints is 55–65 KB classical, ≈ 60–80 KB at
  quantum-128 **[E]**.
- **Time.** The paper gives no prover/verifier timings. The verifier is *linear* in the statement
  (it reads the constraint matrices); succinct verification needs Greyhound (§4). LaZer reports a
  LaBRADOR prover of 0.6 s for 1 024 aggregated FALCON signatures, 65 s and 25.5 GB for 100 000
  **[A]**; scaled by witness size, a 2^23-constraint emulated tx is seconds **[E]**.
- **Zero knowledge.** *Not* zero-knowledge (§1, l.130-139 of the PDF): the authors propose composing
  it with a ZK linear-size proof (LNP22) first, which LaZer does, at a cost of tens of KB more.
- **Code.** `github.com/lattice-dogs/labrador`: C, no licence file (GitHub: NOASSERTION), last push
  2025-02-20, no audit **[A]**. Also shipped inside LaZer (MIT).
- **Fit for krado.** Native modulus is not `p`: KoalaBear must be emulated (×20–40 constraints) or the
  relation rewritten over `Z_q`. Poseidon1 `x^3` has no lattice-friendly analogue; a lattice-native
  hash (Ajtai/SIS) would change every digest in spec 01 — a new protocol, not a new proof system.

## 4. Greyhound (Nguyen–Seiler, CRYPTO 2024, ePrint 2024/1293)

- **What it is.** A polynomial commitment over `Z_q[X]/(X^d+1)`, odd prime q: a √N-size three-round
  evaluation proof whose verifier is then itself proved with LaBRADOR, giving polylog proofs and
  verification; binding from Module-SIS, transparent **[A]**.
- **Numbers (one Sapphire Rapids core, 3.2 GHz) [A]:** polynomials of N = 2^26 / 2^28 / 2^30
  coefficients: proof 46 / 53 / 53 KB; commit 4.37 / 21.2 / 132 s; prove 2.03 / 8.21 / 41.2 s;
  verify 0.49 / 1.15 / 2.80 s. FRI-PC at 2^26 in the same table: 740 KB, verify 0.041 s **[A]**.
- **Reading.** Greyhound buys 15× smaller proofs than FRI at ≈ 12× slower verification; at krado's
  scale (a 2^23-coefficient witness) we expect ≈ 40–45 KB, ≈ 1 s commit+prove, ≈ 0.3 s verify
  **[E]** — verify above Q128's 89–150 ms. A full SNARK on top (a PIOP for the tx relation plus
  Greyhound) does not exist as code; LaZer wires Greyhound only as a PCS.
- **ZK:** hiding by adding LWE randomness to outer commitments (honest-verifier, as described in
  the paper) **[A]**; not implemented as a separate audited mode.


## 5. LaZer (Lyubashevsky, Seiler, Steuer — IBM Research Zurich; CCS 2024, ePrint 2024/1846)

- **What it is.** A library: C core, Python front end. Layers: polynomial/ring arithmetic, the
  LNP22 linear-size ZK proofs (ePrint 2022/284: exact ℓ2-norm proofs of `As = t`, MSIS/MLWE),
  LaBRADOR as the succinct layer, and a parameter script that picks ring, modulus and ranks for a
  given relation and norm bounds **[A]**.
- **Numbers [A]:** LaBRADOR proofs ≈ 60 KB "for arbitrarily large witnesses"; aggregation of
  FALCON signatures: 1 024 sigs → 73.5 KB, 0.6 s, 200 MB; 100 000 sigs → 72.3 KB, 65 s,
  25.5 GB, against a STARK aggregator at 165 KB, 25.7 s, 9.5 GB; an anonymous credential proof of
  29 KB against 79.6 KB earlier.
- **Security target.** The parameter script targets 128-bit Core-SVP; whether it uses the classical
  or quantum sieve exponent must be checked in the script before any krado number is trusted
  (the LaBRADOR paper uses the classical one, §3) **[E]**.
- **Code.** `github.com/lazer-crypto/lazer`: C, MIT, last push 2026-10-09, no audit **[A]**. Its README
  requires Linux x86-64 with AVX-512 and AES-NI, gcc ≥ 13.2, SageMath ≥ 10.2 **[A]**. The most usable entry point for a
  krado experiment (§12).

## 6. Lattice folding: LatticeFold, LatticeFold+, Neo, Lova

Folding replaces "verify a proof inside a proof" (our epoch recursion, 48–70 GB **[E]**) by
"combine two instances into one, check once at the end". The commitments are Ajtai (SIS), so the
accumulator is post-quantum, unlike Nova/HyperNova (discrete log).

- **LatticeFold** (Boneh–Chen, ePrint 2024/257): folds R1CS/CCS over a cyclotomic ring with a
  64-bit modulus; norm control by sumcheck-based range proofs; claimed "as performant as
  HyperNova" **[A, estimate, no full benchmark]**. Neo (Remark 2) shows its Goldilocks instance has
  only ≈ 64-bit security against the NTT-slot structure **[A]**. Code: `NethermindEth/latticefold`,
  Rust, Apache-2.0, last push 2026-05-01, unaudited, research quality **[A]**.
- **LatticeFold+** (Boneh–Chen, CRYPTO 2025, ePrint 2025/247): algebraic range proof and double
  commitments, prover 5–10× faster than LatticeFold **[A, est.]**. Candidate parameters (p. 42): q of
  128 bits, d = 64, κ = 9, R1CS of 2^25 over `F_q^4`, "128-bit conjectured" via APS15 **[A]**;
  fold proof < 200 KB (≤ 100 KB optimised) **[A, est.]**. **No implementation** ("future work").
- **Neo** (Nguyen–Setty, ePrint 2025/294): folding CCS over small prime fields with
  "pay-per-bit" Ajtai commitments (cost proportional to witness bit-width — attractive for 31-bit
  values). Parameter sets **[A]**: almost-Goldilocks, `X^64+1`, κ = 13, m = 2^26, ≈ 127 bits
  (lattice-estimator, App. B.12); Goldilocks with `Φ_81`, d = 54, κ = 16, ≈ 128 bits, challenge set
  ≈ 2^125; Mersenne-61. **No 31-bit (BabyBear/KoalaBear) set**, no published timings, no public
  code found. Classical estimates; quantum margin not stated.
- **Lova** (ASIACRYPT 2024, ePrint 2024/1964): folding from *unstructured* SIS, q = 2^64; Rust
  (`lattirust`). Table 2 **[A]**: instance 2^17–2^19, IVC proof 16.6–18.2 MB, PCD 41.6–45.3 MB,
  prover 702–3 003 s (32 vCPU). Orders of magnitude worse than our projected epoch costs.

**For krado.** An epoch = up to 720 blocks × tx proofs. Folding would need: (1) the tx relation
itself expressed in the folding scheme (so each tx proof is a lattice instance, not a STARK — a
STARK verifier as CCS is ≈ 2^22+ constraints **[E]** and kills the advantage); (2) a final
compression SNARK (LaBRADOR); (3) zero knowledge for folded witnesses, which none of the four
provides. Today none has 31-bit parameters with an implementation.


## 7. SLAP and other lattice SNARKs

- **SLAP** (Albrecht, Fenzi, Lapiha, Nguyen, EUROCRYPT 2024, ePrint 2023/1469): a FRI-like tree
  commitment with polylog proof and verifier from Module-SIS via the PowerRing-BASIS assumption
  (a newer, less studied structured-SIS variant) **[A]**. Greyhound's comparison lists SLAP-PC at
  785 408 KB for N = 2^30 and as not transparent **[A]**. Of theoretical interest only.
- **Lattice PCP/IOP-based SNARKs with a trusted setup** (designated-verifier or CRS-based) are
  excluded by the "no trusted setup" rule and are not listed.
- **Hash-based alternatives that are sometimes grouped with "PQ SNARKs"** (Ligero, Brakedown,
  Aurora) are larger than FRI at this size (LaBRADOR Table 1: 0.8–10 MB at 2^20 **[A]**) and do
  not change the picture.

## 8. Lattice privacy coins and ring signatures

- **MatRiCT** (Esgin et al., CCS 2019, ePrint 2019/1287) and **MatRiCT+** (S&P 2022, ePrint
  2021/545): lattice RingCT — Monero-style ring signatures plus confidential amounts, `O(log M)`
  ring size; MatRiCT+ 2–18× shorter and 3–11× faster than MatRiCT **[A]**. Anonymity set = the
  ring (tens to thousands), not the whole note set as in krado's shielded pool.
- **SMILE** (Lyubashevsky–Nguyen–Seiler, CRYPTO 2021, ePrint 2021/564): log-size set membership;
  ring signatures ≈ 16 KB for a ring of 2^5 and ≈ 22 KB for 2^25 at ≈ 128-bit (classical) **[A]**.
- **Abelian** (`pqabelian/abec`, `pqabelian/pqringct`, Go): a live lattice-based privacy coin
  whose transaction layer is a lattice PQ-RingCT (`pqringct`; we did not read its design
  documents); repositories active 2026-10, no licence declared on GitHub,
  no external audit found **[A]**. Production-adjacent, but its privacy model (rings) is weaker
  than krado's full-set anonymity, and its transactions are tens of KB with ring-size-bound
  privacy.
- No "lattice Zcash" (shielded pool with full-set anonymity proven by a lattice SNARK) exists in
  production or as a maintained implementation that we found.


## 9. Hybrids: lattice inside, hash outside (or the reverse)

- **(H1) Lattice tx proofs, STARK epochs.** Tx proofs by LaBRADOR (≈ 60–80 KB **[E]**), epoch leaves
  verify them inside a STARK. A LaBRADOR verifier is linear in the statement and works over
  `Z_q[X]/(X^64+1)` with q ≈ 2^32 — foreign arithmetic for a KoalaBear AIR, so the leaf circuit grows,
  not shrinks **[E]**. Worse than today for epochs.
- **(H2) STARK tx proofs, lattice folding of the epoch.** Folding a STARK verifier as CCS costs
  ≈ 2^22+ constraints per tx **[E]**; folding gains appear only when the folded relation is small.
  No advantage until a lattice tx relation exists.
- **(H3) Lattice commitments under a hash-based IOP.** Replace FRI's Merkle commitments by Ajtai
  commitments (Greyhound-style) and keep a hash Fiat–Shamir: proof size drops toward 50 KB,
  verification rises toward 0.3–1 s **[E]**; this is Greyhound + a PIOP, not an existing system.
- **(H4) Final wrap.** Keep Q128 STARKs everywhere, then compress one epoch proof (3.5–5 MB **[E]**)
  by a LaBRADOR proof of "the STARK verifier accepted". Saves bandwidth for proof-synced nodes
  only, adds a second assumption family to the trust base, and still needs ZK composition.
  The only hybrid that does not touch transaction formats; low priority.

## 10. Security models: comparing like with like

- Our STARK level is `min(−log2 ε_rbr / 2, κ/3)` in the QROM (`refimpl/soundness/fri_soundness.py`).
  Lattice papers report *knowledge-soundness of the interactive protocol* plus the *hardness of the
  lattice problem*; their Fiat–Shamir is analysed in the ROM, and multi-round QROM FS bounds for
  these protocols are generic (lossy per round) or absent **[E]**. A fair comparison needs both
  numbers: lattice hardness (quantum Core-SVP) and the QROM FS term.
- **Quantum Core-SVP.** Most lattice SNARK papers (LaBRADOR, Neo, Lova) target 128 bits with the
  *classical* sieve exponent 0.292 **[A]**. The quantum exponent 0.265 (Laarhoven) gives ≈ 116 bits at
  the same parameters **[E]**. Kyber/ML-KEM-768 uses ≈ 0.265·β for its quantum Core-SVP;
  our target needs that. Re-run the lattice-estimator (`malb/lattice-estimator`) for every
  candidate parameter set with quantum cost models before quoting a level.
- **Known revisions.** Neo Remark 2: LatticeFold's Goldilocks instantiation has only ≈ 64-bit
  security because `X^64+1` splits into NTT slots over Goldilocks and soundness then rests on a
  small slot field **[A]**. Lesson: small-field + cyclotomic ring choices need slot analysis;
  any 31-bit (KoalaBear) instance would need it too (`X^d+1` splits heavily mod p).
- **Unstructured vs structured.** Module-SIS/LWE (ML-KEM, ML-DSA family) is the standardised
  structure; PowerRing-BASIS (SLAP) and the "double commitments" of LatticeFold+ add structure
  with less cryptanalysis.


## 11. Recommendation

- **Transaction proofs: not now.** Size is the only win (≈ 12–20× **[E]**). Against it: no quantum-128
  parameter set published for the tx-sized case, no ZK in LaBRADOR itself, no QROM FS analysis,
  verification linear (LaBRADOR) or ≈ 0.3–1 s (Greyhound) against 89–150 ms, unlicensed or
  unaudited C code, AVX-512-only builds, a foreign modulus for KoalaBear/Poseidon1, and a second
  assumption family next to the hash-only design (spec 08). Q128 stays the consensus plan.
- **Epoch aggregation: not now, watch.** Lattice folding is the only line that could undercut the
  48–70 GB recursion, but it needs a lattice tx relation first, has no 31-bit parameters, no ZK,
  and the only benchmarked scheme (Lova) is 16–45 MB per proof. Re-check when Neo or
  LatticeFold+ publishes code with small-field parameters and timings.
- **Worth doing:** one bounded experiment (§12) to replace our estimates by measurements, because
  the size gap (≈ 1 MB vs ≈ 60–80 KB) is large enough that a positive result would justify a
  second design study. Effort ≈ 1–2 person-weeks; no consensus code touched.

## 12. The deciding experiment

Build (outside consensus, a scratch crate or a LaZer Python script, on the build box with AVX-512):
1. **Relation.** The 8→2 tx relation as quadratic constraints over LaZer's ring: Poseidon1
   (`x^3`, R_F 8, R_P 23, width 24) emulated over q with a 31-bit reduction per product, plus
   range checks for values and the Merkle paths. Record the exact constraint count (our
   estimate: 2^22–2^23).
2. **Parameters.** Run LaZer's parameter script, then `malb/lattice-estimator` on the result with
   the *quantum* Core-SVP model; raise ranks until ≥ 128 bits quantum. Record the FS soundness
   per round and the QROM bound that applies.
3. **ZK.** Compose with LNP22 (as LaZer does for credentials) so the proof hides the witness.
4. **Measure**, same build box, same thread counts as `docs/benchmarks/q128.md`: proof bytes, prove time
   (1 and 8 threads), verify time, peak RSS; 20 runs, min/mean/max.

Decision rule (set now): pursue a lattice design study only if the ZK proof is ≤ 150 KB, verify
≤ 300 ms single-thread, prove ≤ 10 s at 8 threads, with ≥ 128-bit quantum Core-SVP from the
estimator. Otherwise close the track until a folding scheme ships 31-bit parameters with code.
Optional second step if it passes: fold 2^10 such instances with LatticeFold
(`NethermindEth/latticefold`) to estimate epoch cost.

**Result (2026-12-04): fail** — 134 KB and 132-bit quantum Core-SVP, but 31 s to verify and 89 s
to prove; the track is closed. `docs/benchmarks/lattice-tx.md`.


## 13. Sources

Papers (IACR ePrint, read from the PDFs via web.archive.org on 2026-12-04):
- LaBRADOR — W. Beullens, G. Seiler, CRYPTO 2023, ePrint 2022/1341 (§6.1 parameters, Table 1 sizes).
- Greyhound — N. K. Nguyen, G. Seiler, CRYPTO 2024, ePrint 2024/1293 (Tables 1–2).
- LaZer — V. Lyubashevsky, G. Seiler, P. Steuer, CCS 2024, ePrint 2024/1846 (Tables 1–2).
- LNP22 — V. Lyubashevsky, N. K. Nguyen, M. Plançon, CRYPTO 2022, ePrint 2022/284.
- LatticeFold — D. Boneh, B. Chen, ePrint 2024/257.
- LatticeFold+ — D. Boneh, B. Chen, CRYPTO 2025, ePrint 2025/247 (parameters p. 42).
- Neo — W. Nguyen, S. Setty, ePrint 2025/294 (§6 parameters, Remark 2, App. B.12).
- Lova — ASIACRYPT 2024, ePrint 2024/1964 (Table 2).
- SLAP — M. R. Albrecht, G. Fenzi, O. Lapiha, N. K. Nguyen, EUROCRYPT 2024, ePrint 2023/1469.
- MatRiCT — M. F. Esgin et al., CCS 2019, ePrint 2019/1287; MatRiCT+ — S&P 2022, ePrint 2021/545.
- SMILE — V. Lyubashevsky, N. K. Nguyen, G. Seiler, CRYPTO 2021, ePrint 2021/564.

Repositories (GitHub API, 2026-12-04): `lattice-dogs/labrador` (C, no licence, last push
2025-02-20); `lazer-crypto/lazer` (C + Python, MIT, 2026-10-09); `NethermindEth/latticefold` (Rust,
Apache-2.0, 2026-05-01); `pqabelian/abec`, `pqabelian/pqringct` (Go, no licence, 2026-10).
Estimator: `malb/lattice-estimator`.

In this repository: `docs/benchmarks/q128.md:86-99` (Q128 measurements), `docs/design/pq128.md`
§2.3 (epoch projections), `docs/benchmarks/circuit-params.md` (tx circuit shape),
`spec/01-primitives.md:33` (Poseidon1 rounds), `refimpl/soundness/fri_soundness.py` (QROM metric).

