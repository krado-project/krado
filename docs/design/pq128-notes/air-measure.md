# kd-circuit pq128 AIR — measurements (build box, ProofParams::V1, release, RAYON_NUM_THREADS=8)

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

| | 2→2 | 8→2 |
|---|---|---|
| used rows / trace height | 3664 / 4096 | 5200 / 8192 |
| main columns | 88 (+5 hiding) | 88 (+5 hiding) |
| public values | 72 | 126 |
| constraints (max degree 4) | 1100 (was 1022) | 1154 (was 1070) |
| periodic columns / selector recursion cost (Σ periods) | 108 / 47 664 | 114 / 129 584 |
| batched polys (V1 / Q128) | 276 / 496 | 276 / 496 |
| prove median (3 runs) | 533 ms | 1322 ms |
| verify median | 15.3 ms | 22.0 ms |
| proof size (min/max/mean) | 325 141 / 334 261 / 330 741 B | 361 397 / 366 437 / 363 909 B |
| p3-security proven (UDR / Johnson) | 128 / 120 | 128 / 119 |
| peak RSS | 97 MB | 196 MB |

Layout test budget raised: 40 000 / 90 000 → 60 000 / 150 000 (cost grows with height:
region indicators are full-height periodic columns).
Calculator: `fri_soundness.py --columns 93 --constraints 1100|1154 --batched-polys 276
--trace-log 13|14 ...` (commands printed by `examples/circuit.rs bench`).
Vectors: tx_proof_2to2.bin 330 853 B sha256 bacc08f1…a757; tx_proof_8to2.bin 367 445 B sha256 1c04fdf3…3c38.
