# kd-circuit AIR layout for pq128 (plan for M2)

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

Columns (88): S 0..24 | A 24..48 | R 48..70 (R_a = R[0..11], R_b = R[11..22]; Merkle: R[0..11] left
child, BIT = R[11]) | DM 70 | V 71..75 | ACC 75..79 | AR 79..88. Range-check rows: 64 bit cells
S ‖ A ‖ R[0..16] (unchanged).

## Input segment (16 blocks, 43 perms, unchanged order NK AK OK1 | OK2 PD1 PD2 | NF1 NF2 CM1 | CM2 CM3 M0 | …)

| perm.0 / chain at .4 | input (rate 12) | constraint |
|---|---|---|
| NK, AK (SkIn) | [ds, 9, sk(9), 0] | S[2..11] = R_a[0..9], S[11] = 0 |
| AK.4 → OK1 (ChainAk) | [DS_OK, 19, t, X(9)] | S'[3+k] = ak + t(AR − ak), k < 9; OK1In: t boolean |
| OK1.4 → OK2 (ChainOk) | [nk(9), st 9..24] | S'[k] = R_b[k] k < 9, A[k] else |
| OK2.4 → PD1 (ChainPd) | [DS_PD, 15, ok(0..10)] | S'[2+k] = A[k] k < 10; **SetOk**: R_a[10] = A[10] |
| PD1.4 → PD2 (ChainPd2) | [ok(10), d(4), st 5..24] | S'[0] = R_a[10]; S'[5..24] = A[5..24] |
| PD2.4 (SetPd) | | R_a[0..11] = A[0..11] (pd) |
| PD2.4 → NF1 (ChainNf1) | [DS_NF, 18, nk(9), rho(0)] | S'[2+k] = R_b[k]; Nf1In: S[11] = R_b[0] (rho) |
| NF1.4 → NF2 (ChainNf2) | [rho(1..9), st 8..24] | S'[k] = R_b[1+k] k < 8, A[k] else; NF2.4: A[0..9] = nf_i |
| CM1.0 (Cm1In) | [DS_CM, 33, pd(0..10)] | S[2+k] = R_a[k], k < 10 |
| CM1.4 → CM2 (ChainCm2In) | [pd(10), v(4), rho(0..7)] | S'[0] = R_a[10], S'[1..5] = V, S'[5..12] = R_b[0..7], S'[12..] = A |
| CM2.4 → CM3 (ChainCm3In) | [rho(7..9), rcm(9)] | S'[0..2] = R_b[7..9], S'[11..] = A |
| CM3.4 (ChainLeaf), Merkle | [left(11), right(11), 0, 0] | out π[0..11] + left, R[0..11] = left, BIT = R[11] |

Register lifetimes: R_a sk NK.0..AK.0, ok OK2.4..PD1.4 (only R_a[10] is set and read; the carry
moves all 11 cells), pd PD2.4..CM1.4; R_b nk NK.4..PD2.4, rho NF1.0..CM2.4 (9 cells carried).
Outputs: RHO [DS_RHO, 10, nf0(9), j] (no zero cell), rho_out R_b RHO.4..CM2.4; CM1 = [DS_CM, 33,
pd(0..10)] free (Cm1Out has no constraint left and is removed), CM2/CM3 as the input with pd(10)
free. Sponge lengths NK/AK 9, OK 19, PD 15, NF 18, CM 33, RHO 10.

## Signature slot (191 blocks = 3056 rows)

Registers (pool R ‖ V; AR is free until AUTH.4): ACCW = R[0..9], MU = R[9..20] (11, shift
register), Q = R[20], REM = R[21], CSUM = V0, BETA = V1 (step phase-4 row), KC = V2; path LEFT =
R[0..9], NPASS V0, BITP V1, PASS V2, QACC V3, Q.

```text
HEAD   block 0  [MSG, idle, idle | QB1]  MSG.0 = [DS_SIGMSG, q, ρ(4), txid(16), 0^2]; MSG.4: MU ← μ[0..11]
                                         QB1 (row 15): e = 0..5 in cells 8e..8e+7 (7 bits, 1/(q_e−127)),
                                         MU_e ← MU_e − 2^24 q_e; MU_6..10 carried
       block 1  [idle × 3 | QB2]         QB2 (row 31): e = 6..10 in cells 8(e−6)…; MU_0..5 carried;
                                         ACCW ← [DS_WLEAF, 0^8], CSUM = KC = 0
CHAIN  blocks 2..184  546 perm slots in order STEP(0) ABS(0) STEP(1) ABS(1) …  (slot 2k, 2k+1)
                      even block: STEP(3u) ABS(3u) STEP(3u+1) | copy gap
                      odd block:  ABS(3u+1) STEP(3u+2) ABS(3u+2) | gap
                      STEP.0 = [DS_WCHAIN, KC, x(9), 0^13]; STEP.4: β, (1−β)(S'[9..18] − A[0..9]) = 0
                      (S' = the next row: ABS.0 directly or through the copy gap)
                      ABS.0 = [ACCW(9), end(9), 0^6]; ABS.4: ACCW' = A[0..9] + ACCW
PATH   blocks 184..191  levels 0..19, AUTH (unchanged; 9-element nodes: [DS_XNODE, l, a(9), b(9), 0^4],
                      AUTH.0 = [DS_AUTH, h, root(9), 0^13], AUTH.4 → AR)
```

Element e = chains 24e..24e+23 = slots 48e..48e+47 = exactly 16 blocks (256 rows), aligned at
block 2 + 16e; checksum chains 264..272 = blocks 178..183 (6 blocks). Path leaf: the gap of block
183 (ACCW after ABS(272)).

Rows: slot 3056, input 256, output 32, tail 32 → used 3664 (2→2) → 4096, 5200 (8→2) → 8192.
Minimum would be ⌈568/3⌉ = 190 blocks (QB2 in a free chain gap); 191 keeps the head simple and does
not change either height.

## Regions (factorised selectors)

head (blocks 0..1, period 32) | message chains (blocks 2..177, one region, period 256 = one
element; replaces start/middle/end) | checksum (178..183, period 128) | path (184..190, period
128) | input i (period 256) | output 0 (32) | output 1 + tail (64). Region indicators are
full-height columns, so cost ≈ (#regions)·height + Σ patterns; height doubles → budget raised.

## Soundness numbers to update in docs
q_e: 7 bits + inverse per element, 11 elements; μ_e = r_e + 2^24 q_e with r_e < 2^24 (24 peeled
bits), q_e ≤ 126 ⇒ < 127·2^24 < p: unique. Checksum ≤ 264 < 2^9 (9 bits). Carries of the balance
unchanged (5-bit signed carries, 4 limbs, at most 8 inputs + fee).
