# Independent review: periodic LDE table by period (2026-11-23)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Scope: register C11; `vendor/patches/plonky3/0004-periodic-lde-table-by-period.patch`,
its applied code in `p3-fri/src/periodic.rs` and `p3-uni-stark/src/prover.rs`, and the
periodic-table and DFT interfaces they use. Reviewed at `historical-commit-067`.
Patch SHA-256: `f4be8117e7b72d8a91b803cb0a9a829b5d5ae1f3246929b322ee4b3f6903f5c5`.
The reviewer did not author the optimization. No production cryptographic source, parameter, proof vector
or verifier key was changed during this review. A focused integration test was added in
`crates/kd-epoch/tests/periodic_lde_table.rs` using only existing dependencies and the public
`p3_fri::TwoAdicPeriodicEvaluator` re-export; no vendored source or patch was changed.

**Verdict: retain the patch.** No soundness, zero-knowledge, transcript, ordering or memory-safety
defect was found in the change. The grouped evaluations are algebraically equal to the previous
padded evaluations. The two parallel loops preserve the same table and packed-row order.

This is one independent technical review of already vendored code. Vendored code is class C
under `docs/governance.md` §3.3 even when it only changes prover performance. This document
records neither two maintainer approvals nor a new external audit. Required integration gates
and the governance process remain separate from the mathematical review.

## 1. What changed

The former table builder repeated every column to the largest period `M`, extended each
column separately to `M * b` rows, and transposed those columns into row-major order. The new
builder groups columns of the same period `p`, extends each group at its own `p * b` height,
and copies the repeated results into the same `M * b` by `C` output table. Here `n` is the
trace height, `b` the LDE blowup, and `C` the number of periodic columns.

The second hunk changes only the gather into packed field elements: the outer range of row
groups is parallel instead of sequential. It retains the inner column order and lane lookup.
Neither hunk changes the AIR, symbolic constraint analysis, verifier, proof layout, commitment
scheme, randomizer, challenge schedule, grinding rule or verifier-key generation.

The separate parallel transaction constraint pre-check described in
`docs/benchmarks/prove-threads.md` is not part of patch 0004 and is outside this review.

## 2. Equality of the field evaluations

Let `omega_k` be the compatible primitive root for a subgroup of power-of-two order `k`, and
let `q_p` be the degree-`< p` polynomial interpolating one column's `p` values on that subgroup.
Every allowed period is a power of two dividing `n`; consequently `p` divides the largest
period `M` too. Repeating the column to `M` values interpolates exactly

```
q_M(X) = q_p(X^(M/p)).
```

Both sides have degree below `M` and agree at every `omega_M^i`, so uniqueness of
interpolation proves the equality, including period one and non-minimal declared periods.
For LDE shift `s`, the old construction evaluates at

```
q_M(s^(n/M) * omega_(M*b)^i)
  = q_p(s^(n/p) * omega_(p*b)^i).
```

This is precisely the smaller group's coset LDE, with shift
`lde_shift^(lde_len / (p * blowup)) = s^(n/p)`. Its row period is `p * b`, so the new
`row_idx & (group_height - 1)` repetition is correct. It also equals the verifier's
projection of the full LDE point:

```
q_p((s * omega_(n*b)^i)^(n/p)).
```

The argument is over exact finite-field arithmetic. It does not depend on floating point,
FFT rounding, the distribution of the column values, the column declaration order or whether
several columns share a period. It works for `M < n`, `b = 1`, `p = 1`, and `M = n`.

The generic evaluator's existing code ignores `trace_domain.shift()` on both the table and
point-evaluation paths. This patch preserves that behavior. Krado's configured two-adic PCS
constructs its natural trace domain with shift one (`TwoAdicFriPcs::natural_domain_for_degree`,
also delegated to by `HidingFriPcs`), which is the subgroup assumption used above. This review
does not establish new semantics for an arbitrary shifted trace domain.

## 3. Ordering, parallelism and bounds

- `coset_lde` in `p3-dft` already calls the batched transform on a one-column matrix. The patch
  uses that same transform directly on several independent columns. Both paths call
  `to_row_major_matrix()`. This normalization matters for krado's `Radix2DitParallel`, whose
  native output is a bit-reversed matrix view; the patch does not copy physical bit-reversed
  rows as though they were logical rows.
- Groups retain first-seen period order and retain each member's original column index. Each
  group contributes one value to each of its original output columns. No column is omitted or
  written twice, including interleaved duplicate periods.
- Output `par_chunks_mut(C)` hands disjoint complete rows to workers. Groups and their LDE
  buffers are immutable by then. There is no shared mutable accumulator, RNG or unsafe block
  added by the patch. DFT groups themselves are built by ordinary sequential `map`; their
  existing internal DFT parallelism is unchanged.
- The packed gather starts with the ordered range `0..groups_in_period`, expands each group
  with an ordered sequential column iterator, then collects to a vector. Rayon
  `flat_map_iter` and vector collection preserve this logical traversal order; worker
  completion order does not determine the output offsets. The consumer still indexes
  `group * ncols + col`. Lane values still use `PeriodicLdeTable::get`, including wraparound
  when a compact table is smaller than the packed field width.
- Existing `PeriodicColumns::new` rejects a zero or non-power-of-two period and any period not
  dividing the trace height. Empty column declarations return before grouping or chunking.
  Every nonempty group has positive width; `p * b` is a nonzero power of two, justifying the
  bit mask.
- The checked final capacity is `M * b * C`. Once that check succeeds, the new unchecked
  products are bounded by it: `p * width <= M * C`, `p * b <= M * b`, and
  `(p * b) * width <= M * b * C`. The source-row slice endpoints are bounded by that group's
  output length. There is no new integer-overflow path for an accepted shape.
- The sum of retained group LDE buffers is `b * sum(p * columns_of_period_p)`, at most
  `M * b * C`, before allocating the same final rectangular table. DFT scratch storage and
  allocator failure remain dependency/runtime concerns; the patch adds no untrusted proof
  length or new verifier allocation. Invalid AIR declarations are local programming errors,
  not a newly exposed parser for network data.

Primary implementation sources inspected for the DFT and ordered collection are the locked
`p3-dft` 0.9.0-rc.2 `src/traits.rs` / `src/radix_2_dit_parallel.rs` and Rayon 1.12.0
`src/iter/flat_map_iter.rs` / `src/iter/from_par_iter.rs`. The cached crate archives' SHA-256
values were checked against `Cargo.lock`, and those inspected files were compared byte for
byte with the archives. No external commentary was needed for the argument.

## 4. Evidence actually executed in this review

A small independent Python calculation used naive inverse DFT coefficients and Horner
polynomial evaluation, with no Rust, FFT library or project field implementation. It compared
three evaluations: the old padded polynomial, the shorter polynomial with repeated rows, and
the shorter polynomial at the verifier's projected full-domain point.

It covered both KoalaBear (`2130706433`, generator `3`) and BabyBear (`2013265921`, generator
`31`); trace sizes `1, 2, 4, 8, 16, 32, 64`; every power-of-two maximum period up to each trace;
blowups `1, 2, 4, 8`; shifts `1, generator, 7, -1`; and five interleaved columns with duplicate
periods and period one. Values were generated by Python `Random(4004)`.

Result: **896 domain/table cases, 148200 field cells, all three values equal**. SHA-256 of
all old-construction cells, as four-byte little-endian integers in the loop order of the
reproducer below:
`86fadbc5d58b7afd3957d46f16c35c20bd865418485bcc263fb4e04d4d45dd55`.

This execution checks the finite-field identity and row-index formula. It does not execute
the Rust grouping, a SIMD backend, Rayon, serialization or a complete proof.

## 5. Existing tests, historical evidence and remaining checks

Existing focused coverage:

| Test | Evidence supplied |
|---|---|
| `p3-fri` `periodic::tests::grouped_lde_table_matches_padding_to_the_longest_period` | Direct cell equality against the old padded construction; BabyBear / `Radix2Dit`, interleaved periods `16,1,4,64,16,2,64,8,4`, 64-row trace, blowup 8, modular lookup beyond the compact table |
| `p3-fri` periodic rejection tests and `p3-uni-stark/tests/periodic_column_shape.rs` | Malformed declarations are refused; verifier returns shape errors for empty, non-power-of-two and oversized columns |
| `p3-uni-stark/tests/periodic_air.rs` | End-to-end periodic AIR proofs, including `Radix2DitParallel`, hiding PCS, period one with a shorter-than-trace maximum period, and a tiny quotient smaller than SIMD packing width |
| `p3-uni-stark/tests/periodic_shape_agreement.rs` | The debug AIR screen and commitment-side shape rule agree on accepted and rejected declarations |

The committed historical `docs/benchmarks/prove-threads-raw/ident2.log` records zero proof
identity mismatches for the pre-/post-patch comparison with grinding disabled and equality
for the recorded 16-thread grinding comparison. It contains six baseline proof hashes and
`EXIT=0`. This supports the original optimization report; it is historical evidence, not a
fresh proof comparison by this reviewer. Changing thread counts may select a different valid
grinding witness, so byte identity must hold the randomness and grinding witness fixed.

The mathematical equality makes the quotient values unchanged, and the patch has no
transcript side effect. Therefore complete proof bytes are unchanged when all other inputs,
randomness and selected grinding witnesses are identical. This conditional statement is
stronger and more precise than treating every multithreaded proof run as deterministic.

No Rust build, Rust test, server job, benchmark, new proof-identity run or full quality gate
was executed by this reviewer. The coordinator runs the gates separately. Useful commands
for the locked vendored workspace, with its own target directory under the shared heavy lock:

```sh
cargo test --locked --manifest-path vendor/plonky3/Cargo.toml \
  -p p3-fri --lib periodic::tests
cargo test --locked --manifest-path vendor/plonky3/Cargo.toml \
  -p p3-fri --lib periodic::tests --features parallel
cargo test --locked --manifest-path vendor/plonky3/Cargo.toml \
  -p p3-uni-stark --test periodic_air --test periodic_column_shape \
  --test periodic_shape_agreement --features parallel
```

The new `kd-epoch` integration test `periodic_lde_table` adds the missing production-kernel
comparison without copying the old padding algorithm. It computes inverse-DFT coefficients
and Horner evaluations using integer arithmetic modulo the specified KoalaBear prime, then
compares the actual public table builder with that oracle. Both `Radix2Dit` and the production
`Radix2DitParallel` are covered. Cases include trace heights one through 64, every valid
maximum period, blowups one through eight, four shifts, interleaved duplicate periods,
period-one columns, one- and three-thread pools, and repeated lookups beyond the whole LDE
domain. The engines are reused across shapes/pools to exercise their twiddle caches. A second
test checks empty declarations for both kernels. This test was written and rustfmt-checked
but **not executed by this reviewer**; the coordinator must run it and the gates:

```sh
cargo test --locked -p kd-epoch --test periodic_lde_table
```

The remaining suggested coverage improvement is a fresh fixed-randomness proof-byte comparison
against the old construction on the current transaction circuit. No production source change
is required by a confirmed finding from this review.

## Appendix: independent arithmetic reproducer

Run with `python3 -I`; this uses only the standard library.

```python
from hashlib import sha256
from random import Random


def coeffs(values, q, g):
    n = len(values)
    w = pow(g, (q - 1) // n, q)
    iw, invn = pow(w, -1, q), pow(n, -1, q)
    return [sum(v * pow(iw, i * k, q) for i, v in enumerate(values))
            * invn % q for k in range(n)]


def eval_at(a, x, q):
    y = 0
    for c in reversed(a):
        y = (y * x + c) % q
    return y


rng = Random(4004)
cells = cases = 0
digest = sha256()
for q, g in [(2130706433, 3), (2013265921, 31)]:
    for n in [1, 2, 4, 8, 16, 32, 64]:
        for m in [1 << k for k in range(n.bit_length())]:
            ps = [m, 1, max(1, m // 2), m, max(1, m // 4)]
            cols = [[rng.randrange(q) for _ in range(p)] for p in ps]
            for b in [1, 2, 4, 8]:
                for s in [1, g, 7, q - 1]:
                    wn = pow(g, (q - 1) // (n * b), q)
                    wm = pow(g, (q - 1) // (m * b), q)
                    for col in cols:
                        p = len(col)
                        small = coeffs(col, q, g)
                        padded = coeffs([col[i % p] for i in range(m)], q, g)
                        wp = pow(g, (q - 1) // (p * b), q)
                        for i in range(m * b):
                            old = eval_at(padded,
                                          pow(s, n // m, q) * pow(wm, i, q) % q, q)
                            grouped = eval_at(small,
                                pow(s, n // p, q) * pow(wp, i % (p * b), q) % q, q)
                            oracle = eval_at(small,
                                pow(s * pow(wn, i, q) % q, n // p, q), q)
                            assert old == grouped == oracle
                            digest.update(old.to_bytes(4, "little"))
                            cells += 1
                    cases += 1
print("PASS", cases, "domain/table cases,", cells, "field cells; sha256",
      digest.hexdigest())
```

## Coordinator server validation (2026-11-23)

On source tree `historical-tree-076` (base `historical-commit-067`), Rust 1.96.1,
`cargo test --locked -p kd-epoch --test periodic_lde_table` passed both tests in 0.29 s:
production sequential/parallel evaluator against the integer-polynomial oracle and empty
periodic declarations. Raw output (private execution transcript omitted; commands and result limitations retained here).
Whole-workspace all-target Clippy with `-D warnings` also passed. This does not assert a
new proof/key regeneration or the separate vendored-workspace tests listed above.
Full root+wallet gates are still required before integration into main.

Final coordinator gates on tree `historical-tree-070`
(commit `historical-commit-009`) passed: full root+krado-lite checks; five `p3-fri` periodic
tests without parallel, the same five with parallel, and ten periodic AIR/column-shape/
shape-agreement tests. Serial log,
parallel log,
AIR/shape log.
The normal full test suite also regenerated the existing V1 key pins successfully.
Register C11 is closed for its missing internal review/test record; this is not external
audit or two real maintainer approvals under the later public governance process.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
