# kradod dynamic / tool-based audit (main historical-commit-022)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Auditor scope: kd-node, kd-consensus, kd-p2p, kd-storage, kd-tls, kd-pow. Build server
`the build server`, fresh clone `private benchmark working directory (path omitted)` of `repo.git` main
(`historical-commit-022`), own target dirs. Full logs: `private benchmark working directory (path omitted)` (kept).
Date: 2026-11-15.

## Summary

| Task | Result |
|---|---|
| 1 Tests | 416 tests of the six crates pass; kd-node/kd-p2p/kd-consensus run 3× (+1 instrumented) with 0 failures — no flaky tests. Ignored heavy tests run: kd-pow RandomX fast/upstream vectors ok, `devnet_processes` ok (852 s). `v1_e2e` skipped (> 1 h). |
| 2 Coverage | kd-node + kd-consensus + kd-p2p: 90.8 % lines, 89.6 % regions, 89.9 % functions (branch coverage unavailable on stable). Weak spots: 42 of 57 ban (`misbehave`) paths never executed; failed-reorg rollback in `reorg_to_best` never executed; snapshot-sync rejection paths 47–67 %. |
| 3 Clippy extra lints | 530 panic/overflow-class hits in the node crates; triage of every hit: none reachable from untrusted input can panic or wrap. Two `panic!` sites are debug-only with a zero-digest release fallback (Low). `unwrap_used`/`cast_*`: 0 hits. |
| 4 Dependencies | `cargo audit`/`cargo deny`: 1 vulnerability (`ctutils` 0.4.3, timing, Low for the node), unsound `tokio` 1.53.2 `AsyncFd` and `rustix` xattr (unused), 5 unmaintained crates (known). Bans, sources, licences ok. Lock file matches `docs/dependencies.md`. |
| 5 Fuzzing | 14 node-relevant targets × 25 min, ≈ 2.1 × 10^9 executions, **0 crashes / timeouts / OOMs**. Decoder coverage saturated. |
| 6 Soak | Private kradod survived ~20 phases of garbage, half-open floods (500), slowloris, malformed TLS/Hello/messages, PROXY-header fuzz, RPC abuse and valid-request floods with 0 panics. **Memory is not bounded tightly: 60 peers sending unsolicited 32 MiB frames → 2.8 GB peak, 3 rounds → 4.3 GB peak / 3.3 GB retained (F1).** |

## Findings

### F1 — Medium — ≈33 MB of attacker-controlled buffer per inbound peer before any validation; RSS ratchets and is not returned

- **Where:** `crates/kd-p2p/src/framing.rs:46` (`MAX_FRAME_LEN` 32 MiB) and `:184-240`
  (`read_frame_from`: per-type limit only); `crates/kd-p2p/src/message.rs:320` (`BlockData`
  structural max ≥ 32 MiB, likewise `Witness`, `CompactBlock`, `BlockTxs`, `Headers`; `Tx`/
  `StemTx` ≈ 16 MiB) and `:439-445` (`MessageSizePolicy::max_len` depends on the tag only, not
  on whether the message was requested); `crates/kd-node/src/net/peer.rs:503-518` (the whole
  frame is read, then decoded while the payload is still alive, and only then does `handle`
  take a permit of the `IN_PEER_KIB`/`IN_TOTAL_KIB` budget); `crates/kd-node/src/net/manager.rs:1459`
  (`unsolicited block data` is noticed only after read + decode); `crates/kd-node/src/net/mod.rs:745-748`
  (`max_inbound` 64, `max_onion_inbound` 16, 4 per IP, 8 per /24).
- **Evidence (live, `audit-dyn-logs/soak3.log`, `soak4.log`, `soak5.log`, `leak*.log`):** peers that
  complete TLS + `Hello` and send one unsolicited garbage `BlockData` frame of 32 MiB − 4 KiB
  (last byte held back): 8 peers → 283 MB; 60 peers (each from its own 127.x.y.1 /24 in the test) → **2.78 GB peak**; three
  60-peer rounds with fresh IPs → peaks 2.8 / 3.4 / **4.3 GB**, RSS afterwards 1.4 / 2.4 /
  **3.3 GB** (not returned while idle). With the limits of 4 per IP and 8 per /24 an attacker needs ≥ 15 addresses in ≥ 8 /24s for 60
  slots per round (each address is banned per /32 for 24 h afterwards; IPv6 /48s are cheap) and ≈ 2 GB of upload. Extrapolated to all 80 inbound slots: ≈ 2.6 GB held at once
  (+ transient decode copies + the 512 MiB manager queue budget). The retained growth is the
  allocator, not a Rust leak: 8 peers × 10 rounds stays flat at 52 MB; 30 peers × 6 rounds grows
  568 → 2 028 MB with default glibc but plateaus at 1 031 MB with `MALLOC_ARENA_MAX=2` (glibc
  raises its mmap threshold to 32 MiB after the first freed 32 MiB `Vec`, so later frame
  buffers come from per-thread arenas that never shrink).
- **Impact:** a node on a 2–4 GB VPS can be OOM-killed by a moderately resourced attacker;
  any node ends up holding GBs after one attack.
- **Fix ideas:** (1) gate big types on an outstanding request (`BlockData`, `Witness`,
  `BlockTxs`, `Headers`, `SnapshotChunk`, `ChainProof`, …: the peer task knows what it asked for)
  and give unsolicited types (`StemTx`, `Tx` before `GetTx`, `CompactBlock`) their own smaller
  caps; (2) a global semaphore over in-flight frame bytes acquired chunk by chunk in
  `read_frame_from` (the `IN_TOTAL_KIB` budget today only covers *decoded* messages);
  (3) a shorter frame timeout for large frames; (4) an allocator that returns memory
  (jemalloc/mimalloc as `#[global_allocator]`, no `unsafe` in our code) or a bounded arena count.

### F2 — Medium (assurance gap) — ban scoring and failed-reorg rollback are never exercised by tests

- 42 of 57 `misbehave(...)` sites in `kd-node/src/net/**` have zero coverage (list in Task 2),
  including `invalid transaction proof` (`manager.rs:3155`), `invalid epoch proof` (`:3416`),
  `long low-work header chain` (`:2169`), `invalid header` (`:2082`), every snapshot-sync
  rejection (`snapsync.rs:460-481, 706, 719, 815, 1180, 1454`) and every request timeout.
- `kd-node/src/node.rs:1780 reorg_to_best`: the rollback after a failed multi-block reorg
  (`:1870-1879`), the retry with the next best branch (`:1881-1883`), the deep-reorg refusal
  (`:1796-1800`) and the rebuild path when undo records are missing (`:1808-1829`) never run.
- Not a demonstrated bug, but these are exactly the paths an attacker drives; a regression
  there would ship unnoticed. Suggested: integration tests that feed (a) a heavier branch whose
  3rd block is invalid after 2 valid ones and assert the node returns to the old tip with an
  unchanged σ and mempool; (b) each invalid P2P input once and assert the ban score.

### F3 — Low — `ctutils` 0.4.3 (RUSTSEC-2026-0385) and `tokio` 1.53.2 (RUSTSEC-2026-0386) in the lock file

- `cargo audit`/`cargo deny` fail on `ctutils` (non-constant-time mask generation; via
  `digest` 0.11 → `sha3`, `blake2`/`argon2`). No secret-dependent use in the node crates; the
  wallet's Argon2/Blake2 path is the relevant one. `tokio` `AsyncFd` unsoundness: not used.
  `rustix` 1.1.5 xattr unsoundness: not used. Fix: `cargo update -p ctutils -p tokio -p rustix`
  (and in `fuzz/` and `wallet-lite/`), update `docs/dependencies.md`.

### F4 — Low (hardening) — release builds turn an "impossible" non-canonical hash input into a constant zero digest

- `kd-consensus/src/crypto.rs:33-38`, `kd-consensus/src/state.rs:58-64`: `panic!` under
  `cfg!(debug_assertions)`, `[0; N]` in release. Unreachable today (all decoders enforce
  canonicity; fuzzers with debug assertions found nothing), but a future decoder bug would
  make release nodes agree on colliding digests silently instead of rejecting. Prefer a
  `Result` that rejects the block/transaction.

### F5 — Info — duplicated / dead policy tables

- `kd-p2p/src/message.rs:397 MessageType::request_rate` (tested in `kd-p2p/tests/snapshot.rs:496-504`)
  is never used; the node uses its own copy in `kd-node/src/net/peer.rs:331-345` (same values
  today). `kd-p2p/src/snapshot.rs:180 SnapshotError::ban_score` is never used; snapsync uses
  `ban::WRONG_DATA`/`INVALID_BLOCK` directly (consistent today). The tests pin the unused copies,
  so a change to the live tables would not be caught.

### F6 — Info — loopback RPC details

- The loopback RPC answers an HTTP/2 prior-knowledge preface (h2c) — `jsonrpsee`/hyper auto
  mode; the public listeners use hyper with the `http1` feature only (docs/dependencies.md; not
  tested here). A malformed chunked body gets HTTP 500
  instead of 400. Neither is exploitable (loopback is trusted); noted for completeness.

## Task 1 — test suite

Mirrors `scripts/check.sh` (`cargo test`, workspace `[profile.test] opt-level = 2`,
`RAYON_NUM_THREADS=12 RUST_TEST_THREADS=12`), per crate with `--no-fail-fast`. Logs
`audit-dyn-logs/test-<crate>.log`, reruns `rerun{2,3}-<crate>.log`, ignored `ign-*.log`.

| Crate | Passed | Failed | Ignored (not run in default suite) | Time |
|---|---|---|---|---|
| kd-consensus | 88 | 0 | 3 (vector regenerators) | 68 s |
| kd-p2p | 107 | 0 | 1 (vector regenerator) | 29 s |
| kd-storage | 10 | 0 | 0 | 15 s |
| kd-tls | 7 | 0 | 0 | 20 s |
| kd-pow | 25 | 0 | 5 (2 JIT child processes, 2 regenerators, 1 heavy) | 36 s |
| kd-node | 179 | 0 | 2 (`devnet_processes`, `v1_e2e`) | 519 s (mostly compile) |

**Flakiness:** kd-node, kd-p2p and kd-consensus were run 3× in total (runs 2 and 3 in
`job6`), and kd-node/kd-p2p/kd-consensus a 4th time under coverage instrumentation (374 tests):
**0 failures in every run; no flaky test observed.**

Ignored tests run:

- `cargo test -p kd-pow -- --ignored` (minus regenerators): `light_mode_equals_fast_mode` (2 GiB
  dataset) ok; the JIT child tests ok.
- `cargo test -p kd-pow --features upstream-salt -- --include-ignored`: 25 tests ok, including
  `light_mode_matches_upstream_vectors`, `fast_mode_matches_upstream_vectors`,
  `commitment_matches_upstream`, `self_test_uses_upstream_vector`.
- `cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins` (561 s) and
  `cargo test --release -p kd-node --test devnet_processes -- --ignored --nocapture`:
  **`devnet_of_processes_with_wallets` ok in 852 s** (three daemons, real RandomX, real STARK
  proofs; B's balance exactly 105 coins; wallet-rpc transfer; final convergence). Report:
  `audit-dyn-logs/devnet-report.json`, log `ign-devnet-processes.log`.
- **Skipped:** `v1_e2e::v1_end_to_end_with_real_proofs` — five daemons, a real aggregator
  proving every epoch with the V1 relations, a stall long enough for `PRUNE_DEPTH` and a reorg
  below a snapshot base (docs/testing.md "v1 end to end"); well beyond 1 h on the shared
  server. Vector regenerators (`generate*`) were skipped on purpose (they rewrite committed
  files).

## Task 2 — coverage

`cargo llvm-cov --no-report --no-fail-fast -p kd-node -p kd-consensus -p kd-p2p` (stable
1.96.1, test profile opt-level 2, source-based coverage; the `kradod` child processes spawned
by the integration tests are instrumented too). 374 tests passed, 0 failed under
instrumentation. **Branch coverage is not available** on the stable toolchain (`-Z
coverage-options=branch` is nightly-only, and the build server's nightly lacks
`llvm-tools`); region coverage is given as the closest proxy. Files:
`audit-dyn-logs/cov-summary.txt` (all crates), `cov.json`, `cov.lcov`, `cov-text/` (annotated
sources), `cov-node-crates.txt`.

Per file, non-test code of the three crates (lines, line %, region %, function %):

```
file                                                     lines  line%   reg%    fn%
kd-consensus/src/asert.rs                                  149   99.3   99.6  100.0
kd-consensus/src/cbq.rs                                    243   96.7   98.2   94.4
kd-consensus/src/crypto.rs                                  65   73.8   82.2   55.6
kd-consensus/src/econ.rs                                   796   93.8   93.6   81.7
kd-consensus/src/imt.rs                                    570   97.5   97.5   97.0
kd-consensus/src/packing.rs                                345   95.9   97.5   92.7
kd-consensus/src/params.rs                                 136   91.2   92.5  100.0
kd-consensus/src/payee.rs                                  101  100.0   97.7  100.0
kd-consensus/src/reward.rs                                  82  100.0   97.6  100.0
kd-consensus/src/sigma.rs                                  101  100.0   98.0  100.0
kd-consensus/src/state.rs                                  906   93.5   93.4   88.4
kd-consensus/src/state/snapshot.rs                          89   89.9   92.4  100.0
kd-consensus/src/time.rs                                    49  100.0  100.0  100.0
kd-consensus/src/weight.rs                                 184   97.3   97.6   95.7
kd-consensus/src/window.rs                                  75   88.0   89.0   78.6
kd-node/src/backend.rs                                      51   78.4   61.7   70.0
kd-node/src/chain.rs                                       160   97.5   97.2  100.0
kd-node/src/config.rs                                      665   99.4   98.8  100.0
kd-node/src/main.rs                                        382   75.1   73.5   65.9
kd-node/src/mempool.rs                                     354   99.2   98.9   97.4
kd-node/src/miner.rs                                       123   80.5   72.7   91.7
kd-node/src/net/addrbook.rs                                498   97.0   96.3  100.0
kd-node/src/net/ban.rs                                     112   98.2   98.9  100.0
kd-node/src/net/manager.rs                                2651   86.1   85.0   93.5
kd-node/src/net/manager/snapsync.rs                       1211   81.6   80.7   91.7
kd-node/src/net/manager/tailproofs.rs                      174   77.0   79.8   85.7
kd-node/src/net/mod.rs                                     519   89.6   89.6   88.6
kd-node/src/net/peer.rs                                    642   85.7   84.6   90.9
kd-node/src/net/prefill.rs                                 161   98.8   99.0  100.0
kd-node/src/net/pubnodes.rs                                190   97.9   97.9  100.0
kd-node/src/net/relay.rs                                   450   96.0   95.5   94.8
kd-node/src/net/stats.rs                                   284   97.9   95.8   95.0
kd-node/src/net/sync.rs                                   1355   97.8   97.8   98.3
kd-node/src/net/util.rs                                    166   96.4   93.2  100.0
kd-node/src/node.rs                                       1652   86.9   83.0   91.8
kd-node/src/node/boundary.rs                               307   91.9   88.2   88.0
kd-node/src/node/headersync.rs                             562   86.7   85.9   81.6
kd-node/src/node/history.rs                                262   87.8   82.1   87.5
kd-node/src/node/manifest.rs                               265   89.1   86.1   65.7
kd-node/src/node/recent.rs                                  41   85.4   87.7   85.7
kd-node/src/node/snapdl.rs                                  54  100.0   85.6  100.0
kd-node/src/node/tailproofs.rs                             215   86.5   79.7   88.5
kd-node/src/pow.rs                                         108   90.7   82.2  100.0
kd-node/src/rpc.rs                                         842   72.3   65.7   58.7
kd-node/src/rpc/gate.rs                                    121   96.7   98.1   92.9
kd-node/src/rpc/http.rs                                    694   93.5   94.1   92.4
kd-node/src/seeds.rs                                       105   97.1   91.8  100.0
kd-p2p/src/dandelion.rs                                    353   98.9   98.7  100.0
kd-p2p/src/framing.rs                                      447   87.5   88.8   85.7
kd-p2p/src/handshake.rs                                    399   98.2   97.4   95.9
kd-p2p/src/message.rs                                      554   97.1   97.4   90.0
kd-p2p/src/onion.rs                                        214   99.5   97.8  100.0
kd-p2p/src/snapshot.rs                                     605   97.5   96.6   95.1
kd-p2p/src/transport.rs                                    588   89.3   87.2   87.8
TOTAL 22427 90.8% lines 89.6% regions 89.9% functions
```

(The whole-workspace TOTAL including other crates touched by these tests is 62.3 % lines.)

### Security-relevant code with zero or low coverage

**Ban paths.** Of the 57 `misbehave(...)` call sites in `kd-node/src/net/**` (non-test code),
**42 are never executed by the test suite**:

```
misbehave call sites: 57, never executed by the test suite: 42
kd-node/src/net/manager.rs:993: ban::TIMEOUT "block download timed out"
kd-node/src/net/manager.rs:1001: ban::TIMEOUT "block transactions timed out"
kd-node/src/net/manager.rs:1459: ban::UNSOLICITED "unsolicited block data"
kd-node/src/net/manager.rs:1463: ban::INVALID_BLOCK "block body does not match its header"
kd-node/src/net/manager.rs:1484: ban::UNSOLICITED "unsolicited witnesses"
kd-node/src/net/manager.rs:1638: ban::UNSOLICITED "unsolicited RPC endpoint"
kd-node/src/net/manager.rs:1667: ban::UNSOLICITED "unsolicited public nodes"
kd-node/src/net/manager.rs:1939: ban::UNSOLICITED "unsolicited headers"
kd-node/src/net/manager.rs:1950: ban::BAD_HEADERS "headers are not a chain"
kd-node/src/net/manager.rs:2007: ban::BAD_HEADERS "headers do not connect"
kd-node/src/net/manager.rs:2082: ban::BAD_HEADERS "invalid header"
kd-node/src/net/manager.rs:2169: ban::BAD_HEADERS "long low-work header chain"
kd-node/src/net/manager.rs:2259: ban::UNSOLICITED "unsolicited witnesses"
kd-node/src/net/manager.rs:2277: ban::WRONG_DATA "wrong block transactions"
kd-node/src/net/manager.rs:2349: ban::UNSOLICITED "unsolicited block not found"
kd-node/src/net/manager.rs:2539: ban::INVALID_BLOCK "block body does not match its header"
kd-node/src/net/manager.rs:2864: ban::UNSOLICITED "unsolicited block transactions"
kd-node/src/net/manager.rs:2898: ban::WRONG_DATA "wrong block transactions"
kd-node/src/net/manager.rs:3049: ban::WRONG_DATA "transaction witness above WITNESS_MAX"
kd-node/src/net/manager.rs:3155: ban::INVALID_PROOF "invalid transaction proof"
kd-node/src/net/manager.rs:3372: ban::UNSOLICITED "unsolicited epoch proof"
kd-node/src/net/manager.rs:3416: ban::INVALID_PROOF "invalid epoch proof"
kd-node/src/net/manager/snapsync.rs:368: ban::BAD_HEADERS "headers are not a chain"
kd-node/src/net/manager/snapsync.rs:460: ban::INVALID_BLOCK "header without valid proof of work"
kd-node/src/net/manager/snapsync.rs:467: ban::INVALID_BLOCK "invalid header"
kd-node/src/net/manager/snapsync.rs:470: ban::BAD_HEADERS "headers do not connect"
kd-node/src/net/manager/snapsync.rs:481: ban::INVALID_BLOCK "header breaks a header rule"
kd-node/src/net/manager/snapsync.rs:579: ban::UNSOLICITED "unsolicited chain proof"
kd-node/src/net/manager/snapsync.rs:690: ban::UNSOLICITED "unsolicited snapshot manifest"
kd-node/src/net/manager/snapsync.rs:706: ban::INVALID_BLOCK "empty manifest page"
kd-node/src/net/manager/snapsync.rs:719: ban::INVALID_BLOCK "inconsistent manifest pages"
kd-node/src/net/manager/snapsync.rs:815: ban::INVALID_BLOCK "chunk roots do not give nf_root"
kd-node/src/net/manager/snapsync.rs:979: ban::UNSOLICITED "unsolicited snapshot chunk"
kd-node/src/net/manager/snapsync.rs:1122: ban::UNSOLICITED "unsolicited state fields"
kd-node/src/net/manager/snapsync.rs:1180: ban::INVALID_BLOCK "state vectors do not match state_root"
kd-node/src/net/manager/snapsync.rs:1277: ban::TIMEOUT "headers request timed out"
kd-node/src/net/manager/snapsync.rs:1300: ban::TIMEOUT "snapshot request timed out"
kd-node/src/net/manager/snapsync.rs:1325: ban::TIMEOUT "snapshot chunk timed out"
kd-node/src/net/manager/snapsync.rs:1364: ban::TIMEOUT "history body timed out"
kd-node/src/net/manager/snapsync.rs:1454: ban::INVALID_BLOCK "history body does not match its header"
kd-node/src/net/manager/tailproofs.rs:92: ban::TIMEOUT "block data request timed out"
kd-node/src/net/manager/tailproofs.rs:212: ban::INVALID_BLOCK "block body does not match its header"
```

So the scoring of unsolicited data, invalid headers / low-work header chains, invalid
transaction and epoch proofs received over P2P, invalid snapshot manifests / chunk roots /
state vectors and every request timeout is untested end to end (the decoding layer below is
well covered and fuzzed; the live soak hit only `malformed message` and `oversized frame`).

**Reorg / undo.** `kd-node/src/node.rs:1780 reorg_to_best` 62 % of lines. Never executed:
the deep-reorg refusal (`:1796-1800`, `DeepReorg`, `mark_invalid`), the rebuild-from-boundary
path when undo records are missing (`:1808-1829`), a failing `disconnect` (`:1840-1843`), and
the **rollback after a failed reorg** — disconnecting the partially applied new branch and
reconnecting the original blocks (`:1870-1879`) plus the retry with the next-best branch
(`:1881-1883`). Only the trivial failure (first block of the new branch invalid, nothing
disconnected) is executed, once. This is the code that keeps a node on the honest chain when a
peer feeds it a heavier branch with an invalid block deeper in it.

Other functions matching (reorg|undo|verify|check|ban|snapshot|manifest|chunk|on_*) with
< 75 % line coverage (≥ 8 lines):

```
  0.0%    28 lines  kd-node/src/node.rs:2272  check_template_header
  0.0%    10 lines  kd-p2p/src/transport.rs:468  verify_tls12_signature
 33.3%    30 lines  kd-node/src/net/manager/tailproofs.rs:197  on_tail_proofs_checked
 40.0%    40 lines  kd-node/src/net/manager.rs:2852  on_block_txs
 47.4%    19 lines  kd-node/src/net/manager/snapsync.rs:1173  snap_fields_checked
 50.0%    12 lines  kd-node/src/net/manager/snapsync.rs:1449  history_on_block
 56.4%    39 lines  kd-node/src/node.rs:1222  econ_at
 59.4%    64 lines  kd-node/src/net/manager/snapsync.rs:681  snap_on_manifest
 59.6%    47 lines  kd-node/src/net/manager/snapsync.rs:446  snap_headers_checked
 60.0%    15 lines  kd-node/src/net/manager.rs:3110  verification_done
 60.9%    23 lines  kd-node/src/net/manager.rs:2256  on_witness_outcome
 62.3%    77 lines  kd-node/src/node.rs:1780  reorg_to_best
 62.5%    24 lines  kd-node/src/net/manager.rs:1633  on_rpc_endpoint
 62.5%     8 lines  kd-node/src/net/manager.rs:704  ban_key_of
 64.4%    59 lines  kd-node/src/net/manager.rs:2994  on_tx
 66.7%    18 lines  kd-node/src/net/manager.rs:3399  on_epoch_checked
 66.7%    18 lines  kd-node/src/net/manager.rs:455  accept_loop
 66.7%    18 lines  kd-node/src/net/manager/snapsync.rs:808  snap_roots_checked
 66.7%     9 lines  kd-node/src/rpc.rs:299  cache_manifest
 69.4%    36 lines  kd-node/src/net/manager.rs:3130  on_tx_checked
 70.7%    41 lines  kd-consensus/src/params.rs:128  validate
 71.4%    21 lines  kd-node/src/net/manager.rs:2331  on_block_not_found
 73.5%    49 lines  kd-node/src/net/manager/snapsync.rs:359  snap_on_headers
 74.3%    35 lines  kd-node/src/node/history.rs:286  history_check_tail
 74.6%    71 lines  kd-node/src/net/manager.rs:1426  on_message
```

Functions with no coverage at all (`audit-dyn-logs/cov-zero-fns.txt`, 88 in the three crates):
mostly accessors, `Debug` impls and trait methods of test doubles. Security-relevant ones:
`node.rs:2272 check_template_header` (RPC method, 28 lines, never called by any test),
`snapsync.rs:1432 history_not_found`, `tailproofs.rs:156 tail_proofs_not_found`,
`node/tailproofs.rs:288 tail_block_rejected`, `relay.rs:362 grew` (compact-block growth),
`kd-consensus/weight.rs:37 long_term_median`, `kd-p2p/message.rs:397 request_rate` and
`kd-p2p/snapshot.rs:180 SnapshotError::ban_score` (both dead in production — see Info finding
F5), `transport.rs:468 verify_tls12_signature` (expected: TLS 1.2 is not compiled in; it is
the trait's mandatory method).

## Task 3 — clippy with extra lints

Command (non-test code only: `--lib --bins`, so `#[cfg(test)]` modules are excluded):
`cargo-clippy clippy -p kd-node -p kd-consensus -p kd-p2p -p kd-storage -p kd-tls -p kd-pow --lib --bins -- -W clippy::pedantic -W clippy::unwrap_used -W clippy::expect_used -W clippy::indexing_slicing -W clippy::arithmetic_side_effects -W clippy::cast_possible_truncation -W clippy::cast_sign_loss -W clippy::panic -W clippy::unreachable -W clippy::todo -W clippy::unimplemented`
(log `audit-dyn-logs/clippy-extra.log`, 3 191 warnings over the whole workspace graph; the
workspace path dependencies are linted too).

Hits of the panic/overflow-relevant lints in the six node crates: **530**
(`audit-dyn-logs/clippy-node-risky.txt`). Distribution: `arithmetic_side_effects` ≈ 300,
`indexing_slicing` ≈ 210, `panic` 2, `expect_used` 7 (all in `kd-pow/build.rs`),
`unwrap_used` / `cast_possible_truncation` / `cast_sign_loss` **0** (the first two are already
`warn` in `[workspace.lints]` and `check.sh` runs with `-D warnings`; no `as` cast that can
lose the sign exists in non-test code). Top files: kd-p2p/snapshot.rs 50, kd-consensus/imt.rs
50, kd-node/net/manager.rs 45, kd-consensus/cbq.rs 34, econ.rs 32, kd-node/node.rs 30,
kd-consensus/state.rs 23, kd-p2p/message.rs 19.

**Triage result: no hit reachable from untrusted input can panic or wrap.** Every site was
traced to its protecting bound (prior length check, decode limit, fixed-size array, value
computed locally). The full per-file justification is below; the per-hit dump with source
lines is in the scratchpad (`triage/all.txt`). (Triage done by a delegated code read of every
hit; I spot-checked the `panic!` sites and the frame/peer paths myself.)

Observations (not bugs, but worth knowing):

- **Low / hardening — silent zero-digest fallback in release.** `kd-consensus/src/crypto.rs:33-38`
  (`unreachable_fallback`) and `kd-consensus/src/state.rs:58-64` (`s12`) `panic!` only under
  `cfg!(debug_assertions)` and return an all-zero digest in release builds when a non-canonical
  field element reaches consensus hashing. Today every decoder enforces canonicity
  (`kd-core` `r.canonical`, `Sigma::from_bytes` `is_canonical`, `NfLeaf::decode` imt.rs:60), so
  it is unreachable; but if the invariant ever broke, release nodes would silently agree on a
  colliding zero digest instead of rejecting (debug/test builds would panic, so the test suite
  and fuzzers — which build with debug assertions — would catch it). Consider returning an
  error that rejects the block instead of a constant.
- `ruint` `U256`/`U512` `+ - *` are wrapping in every profile (no overflow panic even in debug).
  All U256 sites (econ.rs 110/344/590/605-648, weight.rs 101-117, asert.rs 43-85, state.rs
  1340-1341) were checked: operands stay below ≈2^200. Divisors are non-zero (weight.rs:96
  `m*m` with m>0, `fee_den.max(1)`, `target+1`, `half_life>0` params.rs:143). The fuzzers and
  tests cannot detect a U256 wrap (no panic), so these deserve a unit test at the extremes.
- `ChainState::from_boundary` (`state/snapshot.rs:77` `h + 1`, `:123` `first + i`): heights are
  computed locally from `last_of(epoch)` and checked (`headersync.rs:508/527/571-575`,
  `snapsync.rs:1142-1156`), not taken from the peer.
- `Instant + Duration` / `Duration * u32` sites (manager.rs:1842, framing.rs:194/202,
  transport.rs:751-752, ban.rs:163, http.rs:687) use config/constant operands only.

Reachable-but-safe, grouped (protecting bound):

- asert.rs (15): timestamps < 2^40 (time.rs MAX_TIMESTAMP); shifts in (-256,256) after
  :36-41; half_life>0.
- cbq.rs (34): fixed 128-node tree, `slot_of` < 64 (:246); `h-60` guarded (:163, :217).
- econ.rs (32): `fees<=g` (:584); `plus>=minus+payouts` (:641); ≤4 claims; REC_SLOTS=1024
  power of two; `epoch_len.max(1)`; saturating_sub on slices.
- imt.rs (50): 41-entry `empty`, k≤40; NF_CAPACITY check (:411, :271); decode len==64 (:60).
- packing.rs (11), payee.rs (6, n≤2^23 :31), reward.rs, sigma.rs (chunks_exact), state.rs
  (`witnesses.len()==txs.len()` :937, `proofs.len()==1` :974), time.rs/weight.rs/window.rs
  (saturating_sub, non-empty checks, `kth_padded` bounds).
- kd-p2p: framing.rs (head_len ≤ 16 < READ_CHUNK), handshake.rs (`len>=HELLO_FIXED_LEN`
  :356), onion.rs (≤5 port digits), message.rs:1023 (read_index :1200), snapshot.rs (fixed
  160-byte Sigma, `checked_sub(63)`, manifest `start>n_chunks` rejected :932), transport.rs
  counters.
- kd-node: manager.rs on_headers :1941-2010 (non-empty, `skip<hs.len()` :1983), snapsync.rs
  (`k=min(anchor_window,b)` :1083), headersync.rs (`chain.len()==b+1`), boundary.rs, manifest.rs
  (epoch>0 guards :322/:355), node.rs, sync.rs, relay.rs (`txs.len()<=missing.len()` :237),
  mempool.rs (index invariants :180-192, :270-283), rpc.rs (`checked_mul` :903), rpc/http.rs,
  rpc/gate.rs, ban.rs, addrbook.rs, pubnodes.rs, peer.rs token bucket, stats.rs, util.rs,
  chain.rs:129.

Not reachable from untrusted input (local config / own DB / constants / build time): message.rs
18 (const `structural_max_len`), dandelion.rs 2, transport.rs 3, kd-pow build.rs 7 + rx.rs 5 +
seed.rs 1, kd-storage 14, kd-tls 2, params.rs 1, reward.rs 2 (test-only helper), node.rs ≈23,
manager.rs ≈15, history.rs 5, tailproofs.rs 1, boundary.rs 1, config.rs 1, miner.rs 1.

Pedantic noise (not triaged): missing `# Errors` docs 545, `must_use` 656, doc backticks 118,
`too_many_lines` (largest 430 lines), similar names, etc.

## Task 4 — dependency audit

Tools installed for this audit into the server's cargo home: `cargo-audit` 0.23.0,
`cargo-deny` 0.20.2, `cargo-llvm-cov` (+ rustup component `llvm-tools` for 1.96.1). Advisory DB
fetched 2026-11-15 (1 509 advisories). Logs: `audit-dyn-logs/cargo-audit.log`,
`cargo-deny.log` (config `audit-dyn-logs/deny.toml`: duplicates/wildcards/unknown sources as
warnings, permissive-licence allow list).

`cargo audit` on `Cargo.lock`, `fuzz/Cargo.lock`, `wallet-lite/Cargo.lock`:

| Crate | Locked | Advisory | Kind | Node impact |
|---|---|---|---|---|
| `ctutils` | 0.4.3 | RUSTSEC-2026-0385 (2026-10-23): `Choice` mask generation and u128 comparisons may compile to branches | vulnerability (timing) | Pulled by `digest` 0.11 (sha3 0.12, blake2 0.11 → argon2 → wallet). The node only hashes public data with SHA3; no secret-dependent `ctutils` comparison in node crates. Wallet side (argon2/blake2 over password-derived data) is outside this scope but should be bumped. **Low**; fix: `cargo update -p ctutils` (≥0.4.4). |
| `tokio` | 1.53.2 | RUSTSEC-2026-0386 (2026-10-13): `AsyncFd::new` safe constructors violate I/O safety | unsound | No `AsyncFd` use anywhere in `crates/` (grep). **Info**; bump to 1.53.3 at the next dependency refresh (docs/dependencies.md says 1.53.3 "fixes nothing used here" — now it fixes a published advisory, update the note). |
| `rustix` | 1.1.5 | RUSTSEC-2026-0486 (2026-10-27): xattr functions with zero-length buffer | unsound | xattr not used. Info. (`Cargo.lock` and `wallet-lite`) |
| `bincode` | 1.3.3 | RUSTSEC-2025-0141 unmaintained | unmaintained | Proof codec of kd-circuit (consensus-relevant decoder of untrusted proofs; canonicality enforced by re-encode, fuzzed by `circuit_proof`). Known, documented choice. Info. |
| `atomic-polyfill` 1.0.3, `derivative` 2.2.0, `paste` 1.0.15, `proc-macro-error2` 2.0.1 | | unmaintained | | build-time / transitive; Info. `ttf-parser` (wallet-lite only). |

`cargo deny`: advisories FAILED (same set), **bans ok, sources ok (crates.io only + workspace
paths), licenses ok**. Duplicate versions (expected, from ecosystem splits): `digest`
0.10/0.11 (+ `block-buffer`, `crypto-common`, `cpufeatures`), `rand` 0.8/0.9/0.10 (+ `rand_core`,
`rand_chacha`), `getrandom` 0.2/0.3/0.4, `syn` 1/2/3, `thiserror` 1/2, `spin`, `itertools`,
`num-bigint`, `hax-lib*`, `r-efi`, `shlex`, `wit-bindgen`. Wildcard warnings are only internal
`path =` dependencies without a version (harmless for an unpublished workspace).

Lock file vs `docs/dependencies.md` (node-relevant pins): rustls 0.23.46, tokio 1.53.2,
aws-lc-rs 1.18.1 / aws-lc-sys 0.45.0, tokio-rustls 0.26.6, rcgen 0.14.10, rustls-webpki 0.103.16,
hyper 1.12.0, hyper-util 0.1.21, jsonrpsee(-server) 0.26.1, redb 4.3.0, tokio-socks 0.5.3,
sha3 0.12.0, libcrux-kem 0.0.10 / libcrux-ml-kem 0.0.11, serde_json 1.0.152, tower 0.5.3,
cmake 0.1.58, zeroize 1.9.1, subtle 2.6.1 — **all match the documented pins**; nothing
unexpected found. `ctutils` is not mentioned in dependencies.md (transitive via `digest`).

## Task 5 — fuzzing

`scripts/fuzz.sh build` (nightly-2026-10-01, cargo-fuzz, `--release --debug-assertions
--sanitizer none`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`, own target dir; build 25.7 min,
`p3-recursion` alone ≈ 20 min / 9.3 GB RSS), then `scripts/fuzz.sh run 1500 7 <14 targets>`:
25 min per target, 7 in parallel, libFuzzer `-timeout=60 -rss_limit_mb=4096` (debug assertions
and overflow checks on, so arithmetic overflow panics count as crashes). Corpus seeded from
the previous campaign's corpus (`private benchmark working directory (path omitted)`, copied, 294 MB).
Logs: `audit-dyn-logs/fuzz/<target>.log`, `summary.txt`.

| Target | Executions | cov (start → end) | ft (start → end) | Artifacts |
|---|---|---|---|---|
| p2p_message | 190 370 473 | 1301 → 1301 | 3062 → 3117 | 0 |
| p2p_framing | 45 812 991 | 1482 → 1482 | 6926 → 7401 | 0 |
| p2p_hello | 194 276 443 | 340 → 340 | 462 → 463 | 0 |
| p2p_snapshot | 10 661 726 | 1131 → 1152 | 2206 → 2342 | 0 |
| consensus_block | 8 555 054 | 1581 → 1592 | 3339 → 3409 | 0 |
| core_block_body | 89 837 343 | 500 → 500 | 1414 → 1440 | 0 |
| core_header | 434 511 405 | 188 → 188 | 322 → 322 | 0 |
| core_tx | 227 712 979 | 158 → 158 | 296 → 296 | 0 |
| core_witness | 266 198 787 | 152 → 152 | 592 → 609 | 0 |
| core_coinbase | 259 925 655 | 192 → 192 | 582 → 588 | 0 |
| core_epoch_proof | 102 872 440 | 197 → 197 | 479 → 479 | 0 |
| core_misc | 166 991 731 | 354 → 355 | 873 → 948 | 0 |
| epoch_proof | 496 461 | 728 → 730 | 1229 → 1237 | 0 (peak RSS 281 MB) |
| p2pool_message | 126 325 939 | 943 → 944 | 2202 → 2295 | 0 |

**0 crashes, 0 timeouts, 0 OOMs in ≈ 2.1 × 10^9 executions.** Edge coverage is essentially
saturated for the decoders (cov unchanged on 9 of 14 targets over 25 min starting from the
previous corpus); only `consensus_block` and `p2p_snapshot` still found new edges, which
suggests the stateful paths (block application, snapshot verification) would profit from
longer runs or structure-aware inputs. Note the fuzzers cover decoders and stateless
validation; the stateful message handlers in `kd-node/src/net/manager.rs` (sync state machine,
ban scoring, snapshot download) are not fuzz targets — they were exercised only by the
tests and by the live soak (Task 6).

## Task 6 — soak / robustness of a live private kradod

Setup: the `kradod` binary from the test build (`target/debug/kradod`: workspace crates at
opt-level 0 with **debug assertions and overflow checks on**, deps opt-level 3) copied to
`private benchmark working directory (path omitted)`; a private devnet (`--genesis-time now`,
`--genesis-btc-hash …a0d17a0d`, so a different network id from the running devnet), fresh
datadir, `--no-seeds`, P2P 127.0.0.1:47480, RPC 127.0.0.1:47481, onion P2P listener
127.0.0.1:47470 with `--onion-circuit-id`, onion RPC listener 127.0.0.1:47472. The running
devnet (38480/38481/38490/38491, kdevnet/) was not touched. Driver:
`audit-dyn-logs/soak.py` (stdlib Python, `python3 -I`; also in the scratchpad). It uses source
addresses across 127.0.0.0/8 to look like many hosts / /24 groups, completes the real
TLS 1.3 `X25519MLKEM768` handshake with ALPN `krado/1` through Python's OpenSSL 3.5.7, echoes the
node's network id to pass `Hello`, and sends Tor PROXY v1 headers with arbitrary circuit ids on
the onion listeners. RSS is sampled every 100 ms from `/proc/PID/status`. All nodes were stopped
by exact PID; logs `audit-dyn-logs/soak*.log`, `leak*.log`, node logs in `audit-dyn-soak/*/node.log`.

| Phase | What | Result |
|---|---|---|
| raw_garbage | 500 TCP connections, 1–8 KiB random bytes, close | alive, RSS 20→21 MB |
| half_open | 500 connections, silent | all 500 closed by the node within 8 s (ClientHello timeout 5 s, per-IP pending limit) |
| partial_clienthello | 200 × TLS record header announcing 16 KiB then stall | dropped, RSS +1 MB |
| tls_garbage_hello | 200 × TLS then garbage `Hello` / `0xFFFFFFFF` length / truncated prefix / truncated frame | all rejected, no error |
| tls_no_alpn | TLS without ALPN | refused |
| random_messages | 60 peers: valid Hello, Ping→Pong ok (60/60), then 300 random tag+body frames | peer banned at the first malformed frame (malformed → score 100 → ban) |
| structured_messages | 51 peers × 20 × extreme-count requests (GetHeaders varint 2^63, GetBlockTxs 100 000 indices, InvTx 1 000, GetSnapshotManifest epoch 2^60, GetChainProof 2^63-1, unsolicited RpcEndpoint, …) | oversized ones banned (`oversized frame`), others answered or ignored; node stays responsive |
| onion_p2p | 7 malformed PROXY headers (TCP4, 200-byte line, random, leading-zero port, UNKNOWN, bare CRLF, truncated) | all closed; 300 half-open circuits dropped; 40 circuits with Hello + 100 random messages handled, Pong 40/40 |
| rpc_garbage (loopback RPC) | random bytes, 2 MB header line, 20 000 headers, bad/200 000-deep JSON, 5 000-deep params, negative/huge Content-Length, bad chunked, foreign Host, Origin, WebSocket upgrade, HTTP/2 preface, TLS on plain port, every method × 21 odd parameter sets (378 calls), 5 000-element batch | 400/431/413/403 or JSON-RPC errors as expected; `chunked_bad` → HTTP 500 (harmless); HTTP/2 preface answered with an h2 SETTINGS frame (loopback RPC also speaks h2c — info); no crash |
| rpc_half_open | 500 idle connections held 30 s | `get_info` still answered during and after |
| rpc_slowloris | 64 × huge Content-Length, 1 byte/s | `get_info` still answered |
| onion_rpc | 400 half-open circuits; 30 × PROXY+TLS `get_info`; 30 × TLS garbage | half-open all closed within 12 s; 30/30 TLS `get_info` ok |
| served (node with 81 mined blocks) | 16 peers × 30 rounds of GetHeaders, GetBlockData(70 ids), GetWitness, GetSnapshotManifest, GetSnapshotChunk, GetChainProof (valid and 2^40), GetEpochProof, GetBlockTxs, GetPeers — reading replies; 16 "deaf" peers that send 300 GetBlockData and never read | 7 840 BlockData and every other reply type served; no errors; deaf peers did not grow memory (RSS 540→544 MB, of which 256 MB RandomX light cache + miner) |

No panic in any node log (`grep -ci panic` = 0 across all runs), process never died, fd count
returned to 14 after every phase, thread count stable.

**Memory under maximal frames (finding F1).** Each peer completes `Hello` and then sends one
`BlockData` frame declaring 32 MiB − 4 KiB (the type's limit is `MAX_FRAME_LEN`), holding back
the last byte:

| Peers (distinct /24) | RSS while held | Peak | RSS after (retained) |
|---|---|---|---|
| 8 | 283 MB | 283 MB | 92 MB |
| 60 (round 1) | 1 991 MB | 2 779 MB | 1 415 MB |
| 60 (round 2, new IPs) | 3 085 MB | 3 415 MB | 2 434 MB |
| 60 (round 3, new IPs) | 4 150 MB | 4 301 MB | 3 347 MB |

So ≈ 33 MB per connection is buffered before any validation; with the default limits
(`max_inbound` 64 + `max_onion_inbound` 16) that is ≈ 2.6 GB of attacker-controlled buffers at
once, plus up to 2× transiently while `Message::decode` runs with the payload still alive
(`peer.rs:503-518`), plus the 512 MiB `IN_TOTAL_KIB` queue. Leak or allocator? Repeated rounds
with fresh IPs: 8 peers × 10 rounds → retained RSS flat at 52–53 MB (no leak). 30 peers × 6
rounds, default glibc: retained 568 → 1 030 → 1 311 → 1 597 → 1 900 → 2 028 MB (growth slowing);
same with `MALLOC_ARENA_MAX=2`: 415 → 928 → 1 031 → 1 031 → 1 031 → 1 031 MB (plateau). So no Rust-
level leak, but glibc's dynamic mmap threshold (32 MiB `Vec` joins after a freed mmapped chunk
raise the threshold) plus per-thread arenas (tokio multi-thread runtime, 36 cores → up to 288
arenas) keep the memory: the RSS ratchets up with each attack round and is not returned.

## Housekeeping

Server: clone `audit-dyn`, target dirs `audit-dyn-target` (11 GB) and `audit-dyn-fuzztarget`
(4 GB) and the soak dir were deleted; `audit-dyn-logs/` (28 MB) is kept, including
`soak.py`, `leak.sh`, `leak2.sh`, `cov*.py`, `deny.toml` and the soak nodes' logs
(`soak-node-logs/`). Installed into the server's cargo home: `cargo-llvm-cov`, `cargo-audit`,
`cargo-deny`, plus rustup component `llvm-tools` for toolchain 1.96.1 (advisory DB in
`~/.cargo/advisory-db`). The running devnet was never touched; every process started was
stopped by exact PID. No commits or pushes.
