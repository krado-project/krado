# experiments/lattice-tx — krado's transaction relation in LaBRADOR (LaZer)

The deciding experiment of `docs/design/lattice-zk.md` §12. Outside consensus: nothing in
`crates/` or `spec/` depends on this directory. Result: `docs/benchmarks/lattice-tx.md`.

| path | what |
|---|---|
| `deps.sh` | rebuilds every third-party dependency on a fresh build box (pinned commits, below) |
| `run.sh` | runs all measurements (LaZer proofs, estimator, Q128 STARK baseline) |
| `census.py` | exact gadget census of the 2→2 / 8→2 relation, parsed from the Rust sources |
| `stark_baseline.sh` | Q128 STARK on the same build box (`docs/benchmarks/q128.md` §3 commands) |
| `relation/` | Poseidon1 reference, the KoalaBear-over-`Z_q` encoder, the LaZer prover driver |
| `security/` | lattice-estimator scripts, the quantum-128 parameter patch, Fiat–Shamir analysis |

## Pinned third-party code (fetched and built only on the build box, never vendored)

| component | source | commit | licence | notes |
|---|---|---|---|---|
| LaZer | `github.com/lazer-crypto/lazer` | `b958e247a2fdb9593b3c25c9603c6c5305c19420` (2026-10-09) | MIT | C + Python (cffi); `make all` builds `liblazer.so`, `liblabrador{32,36,38}.so` |
| LaBRADOR (`src/labrados` submodule of LaZer) | `github.com/lazer-crypto/labrador` | `c1ae0e612d5accd9e7d9d1c264951c1afe949c83` | MIT (via LaZer) | ring degree `N = 256`, `q = 2^LOGQ − QOFF` for LOGQ 32 / 36 / 38 |
| lattice-estimator | `github.com/malb/lattice-estimator` | `67e4e7d7f658b572128c22698a0fb6226e1e8358` (2026-11-27) | LGPL-3.0 | run under Sage |
| toolchain | conda-forge via micromamba | env of 2026-12-04 | — | python 3.11.18, SageMath 10.7, gcc 13.4.0, cmake 4.x, gmp, mpfr, cffi |

The build box's own toolchain (gcc 9.4, python 3.9) cannot build LaZer (README: gcc ≥ 13.2,
SageMath ≥ 10.2), hence the micromamba environment. Two build fixes, both in `deps.sh`, neither
touches LaZer's sources: `CMAKE_POLICY_VERSION_MINIMUM=3.5` (cmake 4 refuses the bundled
`cpu_features` of Intel HEXL) and a `lib64 → lib` symlink (HEXL installs into `lib/`, LaZer's
Makefile links `lib64/`). LaZer is single-threaded (no OpenMP or pthreads in `src/`).

## Reproduce

On a fresh x86-64 box with AVX-512 (≥ 128 GB RAM for the full 8→2 shape):

```
sh experiments/lattice-tx/deps.sh      # micromamba env, LaZer (+ lazer-q128), lattice-estimator
sh experiments/lattice-tx/run.sh all   # census, estimates, LaZer series, full shape, STARK baseline
python3 -I experiments/lattice-tx/fit.py <results.jsonl>
```

`deps.sh` was rebuilt once from scratch. `run.sh` wraps the steps but was not run end to end:
the numbers of the result document come from the same driver through `relation/run_final.sh`,
`run_queue.sh`, `run_after.sh`, `run_omp8.sh`, `security/run_estimates.sh` and
`stark_baseline.sh` (runs of 2026-12-04 and 2026-12-05). Raw outputs are not kept in the
repository: each script writes them into the output directory it is given (`results.jsonl`,
`rss.txt`, one `.out` / `.err` per run), and `fit.py` / `relation/summarize.py` read them from there.
