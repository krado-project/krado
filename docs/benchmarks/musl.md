# Static musl builds versus glibc (D188, register item R13); mimalloc `secure`

The Linux release programs are static `x86_64-unknown-linux-musl` executables since the owner's
decision of 2026-11-16. musl's allocator is known to be slow under multithreaded load, so the
provers, the miner and the wallet scan were measured with the same flags in three builds:

- **glibc**: `x86_64-unknown-linux-gnu` (the earlier release build: dynamic glibc 2.41 of the
  build server, its default linker);
- **musl**: `x86_64-unknown-linux-musl`, `+crt-static`, Bootlin's musl toolchain (musl 1.2.5,
  GCC 13.3), musl's own `malloc`;
- **musl + mimalloc**: the same with `crates/kd-alloc` (mimalloc 3.3.2 as the global allocator,
  what the release ships).

Build server (Xeon E5-2695 v4), commit `historical-commit-003` (glibc, musl) and `historical-commit-007` (musl + mimalloc,
the same code plus `kd-alloc`), the `dist` profile with `-C target-cpu=x86-64-v3` as
`scripts/release.sh` builds the `v3` flavour, programs built by `musl-raw/build-bench.sh`. Every
program ran pinned to the 16 CPUs 32–47 (`taskset`), the three builds interleaved, three rounds,
under the shared `heavy.lock` (`musl-raw/bench.sh`; raw output `musl-raw/bench.log`). Other
concurrent unlocked jobs kept the load average at 11–37 during the run; round 1 was the noisiest
(load 37 at its start), rounds 2 and 3 agree within a few per cent. Medians of the three
rounds (the single rounds in brackets in the raw log):

*These commits predate D191 (2026-11-17): the transaction proofs and the epoch node proofs
measured here are the **Poseidon2** circuits (the slot circuit of D153 and the D65 relations with
the inner CONST table at 2^9, before D191 step 2, D192 and D193). The allocator comparison is
relative and still holds; the absolute proving and verification times are not today's: with
Poseidon1 the transaction proofs take about 2.5× as long (`circuit-params.md` §4) and the node
proofs 1.50–1.61× as long to prove and ≈ 2.3× as long to verify (`epoch-params.md`
§"Poseidon1 node proofs").*

| metric | glibc | musl | musl + mimalloc |
|---|---|---|---|
| 2→2 tx prove, 16 threads, V1 (20-bit grinding), median of 12 | 181 ms | **478 ms (+165 %)** | 150 ms (−17 %) |
| 2→2 tx prove, 16 threads, `--pow 0`, median of 12 | 138 ms | **450 ms (+226 %)** | 115 ms (−17 %) |
| 2→2 tx prove, 1 thread, `--pow 0`, median of 5 | 700 ms | **887 ms (+27 %)** | 681 ms (−3 %) |
| 2→2 tx verify, 1 thread (median of 20) | 18.3 ms | 21.4 ms (+17 %) | 18.1 ms (−1 %) |
| epoch leaf `L2` prove, 16 threads (mean of 6) | 1 480 ms | **4 752 ms (+221 %)** | 1 529 ms (+3.3 %) |
| epoch inner node `I02` prove, 16 threads (mean of 9) | 3 665 ms | **11 543 ms (+215 %)** | 3 730 ms (+1.8 %) |
| epoch chain node `B` / `C` prove, 16 threads (mean of 9) | 3 555 ms | **10 168 ms (+186 %)** | 3 612 ms (+1.6 %) |
| epoch relations key generation (`epoch-tool bench --levels 2`) | 23 s | 43 s | 22 s |
| RandomX v2 light mode, 1 thread (header verification) | 43.3 H/s | 41.2 H/s (−5 %) | 43.5 H/s (+0.5 %) |
| RandomX v2 fast mode, 16 threads (mining) | 3 407 H/s | 3 326 H/s (−2 %) | 3 394 H/s (−0.4 %) |
| RandomX dataset initialisation, 16 threads | 3.44 s | 3.48 s | 3.32 s |
| X-Wing decapsulations (wallet scan), 1 thread | 5 439 /s | 5 405 /s (−0.6 %) | 5 351 /s (−1.6 %) |
| X-Wing decapsulations, 16 threads | 80 382 /s | 81 028 /s | 77 980 /s (−3 %) |

The relative differences are against glibc. Findings:

- **musl's own allocator is not usable for the provers**: multithreaded proving is about three
  times slower (the transaction prover and every epoch relation), single-threaded proving 27 %
  slower. The provers allocate many short-lived vectors on every thread, and musl's `malloc`
  (mallocng) serialises them. RandomX (one large allocation, then no allocation per hash) and
  the X-Wing decapsulation (no allocation) are unaffected.
- **With mimalloc** (`crates/kd-alloc`, musl targets only) every proving and mining metric is
  within 5 % of glibc: the epoch provers 1.6–3.3 % slower (within the round-to-round spread of
  rounds 2 and 3, up to 4 %), the transaction prover faster than with glibc's allocator. This
  is what the release ships.
- There is no node block-validation benchmark; its cost is dominated by the transaction proof
  verification (above, unchanged with mimalloc) and the RandomX light-mode hash of the header
  (unchanged).

`musl-raw/bench-first-run.log` is an earlier run of the same programs (two rounds, without the
epoch benchmark, whose timing wrapper was missing on the server) under a load average of 18–36;
it shows the same picture.

## mimalloc's `secure` mode (2026-11-17, owner decision: measure, then decide)

The owner asked whether the release should use mimalloc's `secure` mode: built with the crate
feature `secure` (`libmimalloc-sys` then defines `MI_SECURE=4`), mimalloc puts guard pages
around its metadata, randomises allocation addresses within its pages, encodes its free lists
(detecting corrupted lists and invalid frees) and detects double frees. Rule set beforehand:
enable it if it costs at most about 10 % on every proving and verification metric, otherwise
keep the default and record the numbers.

Same machine, programs and arguments as above (`dist` profile, `-C target-cpu=x86-64-v3`,
`x86_64-unknown-linux-musl` with `+crt-static`, commit `historical-commit-024`), built twice by
`musl-raw/secure-build.sh`: **default** (what the release ships) and **secure** (the same
plus `features = ["secure"]` on the `mimalloc` dependency of `crates/kd-alloc`; only
`libmimalloc-sys`, `mimalloc`, `kd-alloc` and the programs were rebuilt). Pinned to the 16 CPUs
32–47, three rounds with the order of the two builds alternating (default first in rounds 1
and 3), each round its own job under `heavy.lock` (`musl-raw/secure-bench.sh`; load average
2–11, quieter than the run above). Raw output `musl-raw/secure-bench.log` and
`musl-raw/secure-build.log`; the table is `python3 -I musl-raw/secure-summary.py
musl-raw/secure-bench.log` (which gives the medians of the table above from `bench.log` too).
Medians of the three rounds; peak RSS as `VmHWM` of the program (circuit, epoch-tool) or its
`getrusage` maximum (`musl-raw/rss.py`; RandomX, X-Wing):

| metric | default | secure |
|---|---|---|
| 2→2 tx prove, 16 threads, V1, median of 12 | 133 ms | 144 ms (+8.2 %) |
| 2→2 tx prove, 16 threads, `--pow 0`, median of 12 | 124 ms | 125 ms (+0.2 %) |
| 2→2 tx prove, 1 thread, `--pow 0`, median of 5 | 704 ms | 728 ms (+3.4 %) |
| 2→2 tx verify, 16 threads (median of 50) | 37.0 ms | 37.8 ms (+2.1 %) |
| 2→2 tx verify, 1 thread (median of 20) | 18.1 ms | 18.9 ms (+4.6 %) |
| epoch leaf `L2` prove, 16 threads (mean of 6) | 1 498 ms | **1 688 ms (+12.7 %)** |
| epoch inner node `I02` prove, 16 threads (mean of 9) | 3 495 ms | 3 788 ms (+8.4 %) |
| epoch chain node `B` / `C` prove, 16 threads (mean of 9) | 3 485 ms | **3 903 ms (+12.0 %)** |
| epoch node proof verify (`I02`, `B`, `C`; mean of 9) | 78 ms | **88 ms (+12.4 %)** |
| epoch chain proof verify (`EpochVerifier`, as the node; mean of 3) | 118 ms | **49 505 ms (×420)** |
| epoch relations key generation | 24 s | 26 s (+8 %) |
| RandomX v2 light mode, 1 thread | 40.7 H/s | 42.5 H/s (+4.4 %) |
| RandomX v2 fast mode, 16 threads | 3 695 H/s | 3 553 H/s (−3.8 %) |
| RandomX dataset initialisation, 16 threads | 3.35 s | 3.35 s |
| X-Wing decapsulations, 1 thread | 5 474 /s | 5 470 /s (−0.1 %) |
| X-Wing decapsulations, 16 threads | 84 520 /s | 81 828 /s (−3.2 %) |
| peak RSS, tx prove 16 threads | 139 MB | 157 MB (+13 %) |
| peak RSS, tx prove 1 thread | 126 MB | 109 MB (−13 %) |
| peak RSS, epoch-tool bench (largest step) | 5 979 MB | 6 044 MB (+1.1 %) |
| peak RSS, RandomX (fast mode, 2 GiB dataset) | 2 343 MB | 2 341 MB |
| peak RSS, X-Wing 16 threads | 10.9 MB | 10.6 MB |

**Decision by the rule: mimalloc stays in its default mode.** `secure` costs more than 10 % on
three proving metrics and one verification metric (the epoch leaf, chain-node prove and node
verify, +12 to +13 %, consistent in all three rounds), and it makes the verification of a chain
proof as the node does it (`EpochVerifier::verify_elements`) about 420 times slower: about
49 s instead of 0.12 s in every round, while verifying the same proof object directly
(`node verify` above) costs only 12 % more. The extra time is therefore in the steps that only
the node's path has: the bounded decoding of the proof bytes, the canonical re-encoding and the
attached-statement check (`crates/kd-epoch/src/verifier.rs`, `verify_bytes`), i.e. an
allocation pattern on which `MI_SECURE=4` degrades badly; it was not analysed further, since
the rule already excludes `secure`. With the default mode that path is unaffected (118 ms;
in `bench.log` above 160 ms with glibc, 121 ms with musl + mimalloc). The transaction prover and verifier, RandomX and the X-Wing scan would
have stayed within the limit. What the release forgoes: `secure`'s heap hardening (metadata
guard pages, encoded free lists, double-free detection), which matters only for memory errors
in the C/C++ parts (RandomX, aws-lc, mimalloc itself) and in `unsafe` Rust.
