# Mining: RandomX v2 (D133) and xmrig through `kd-stratum` (`contrib/xmrig/`)

## RandomX v2 (D133), 2026-10-23

Hash rates of RandomX v1 (vendored v1.2.3, main `historical-commit-056`) and RandomX v2 (vendored master
`a901d5b`, branch `randomx-v2`) with the krado salt, and an end-to-end test of xmrig v6.26.0 +
the v2 `contrib/xmrig/0001-rx-xkd.patch` against `kd-stratum` and a devnet `kradod`.

**Machine:** the build server, a QEMU VM: Xeon E5-2695 v4 (Broadwell) 2.1 GHz, 54 vCPU, 16 MiB
L3, AES-NI + AVX2, Debian 13; shared with a live devnet node and its aggregator (load average
4–12 during the runs). No huge pages, no MSR tweaks (as below). All runs on 8 threads pinned to
CPUs 0–7 (`taskset -c 0-7`, xmrig `--cpu-affinity=0xFF`), one after the other.

### Built-in miner and verification (`kd-pow`)

`cargo run --release -p kd-pow --example bench -- 30 8`: light mode on one thread (the cost of
one header verification), fast mode on 8 threads (what `kradod --mine --mining-threads 8` does:
one fast VM per thread on a shared dataset, 185-byte blobs with varying nonce). v2 measures
`Vm::pow` (RandomX v2 hash + commitment); v1 the same harness built on main (`Vm::hash`, v1).
Four alternating runs of 30 s per mode:

| | RandomX v1 | RandomX v2 + commitment | change |
|---|---|---|---|
| fast mode, 8 threads | 2 528 / 2 499 / 2 509 / 2 519 H/s, **mean 2 514 H/s** | 2 211 / 2 217 / 2 199 / 2 243 H/s, **mean 2 217 H/s** | **−11.8 %** |
| light mode, 1 thread | 39.1 / 37.5 / 40.9 / 39.7 H/s, mean 39.3 H/s (25.4 ms) | 38.4 / 38.2 / 37.4 / 38.7 H/s, mean 38.2 H/s (**26.2 ms per header**) | −2.8 % |
| cache init (Argon2d, 256 MiB) | 0.64–0.68 s | 0.64–0.72 s | — |
| dataset init (8 threads) | 5.0–5.4 s | 5.1–5.2 s | — |

Light mode barely changes: per program iteration it computes one dataset item from the cache
(8 SuperscalarHash programs, unchanged in v2), which dominates the cost; the design proposal's
estimate of ≈ +50 % per verified header does not hold on this machine. A wallet syncing 2 803
devnet blocks with header verification on took 148 s in total (below), of which ≈ 73 s are
RandomX. Fast mode loses about 12 %, in line with the maintainers' −2 … −24 % for older Intel
CPUs.

### xmrig `--bench=1M` (fast mode, 8 threads)

`./xmrig --bench=1M --algo=<algo> --randomx-mode=fast --no-huge-pages --randomx-no-rdmsr
--randomx-wrmsr=-1 -t 8 --cpu-affinity=0xFF`, same build (v6.26.0 + both patches), one after the
other:

| algo | RandomX | H/s | hash sum |
|---|---|---|---|
| `rx/0` (Monero) | v1 | **2 702.6** | `898B6E0431C28A6B` (xmrig reference) |
| `rx/2` (Monero v2) | v2 + commitment | 2 433.0 | `88D6B8FB70CD479D` (xmrig reference) |
| `rx/xkd` (krado, D133) | v2 + commitment, krado salt | **2 402.2** (an earlier run at load ≈ 5: 2 440.5) | `9AED5EB859D7B2AD` (both runs) |

v2 is ≈ 10–11 % slower than v1 in xmrig as well; `rx/xkd` runs at the speed of `rx/2` (only the
salt differs). The `rx/xkd` self-test (now in fast mode on a temporary dataset, see
`contrib/xmrig/README.md`) takes 2.4 s.

**xmrig limitation found:** xmrig v6.26.0 implements RandomX v2 only in its fast-mode JIT. Its
light-mode JIT computes `a57e1a97…` for the official `rx/2` test vector 1a (upstream:
`22ec6b86…`; `rx/0` 1a is correct) and its interpreter has no v2 AES mixing, so the light-mode
`rx/xkd` self-test failed. The patch makes `rx/xkd` fast-mode only.

### End-to-end test (v2)

Setup on 127.0.0.1 (own ports and data directory): `kradod --network devnet --no-seeds` (p2p
39780, RPC 39781, no built-in miner; `--no-seeds` was removed by D178 and is now refused, and the
devnet seed list is empty, so to repeat the run today omit it, or use `--exclusive-peer` to
dial chosen peers only), a new wallet (`kd-wallet-cli create`, `miner-pd --sub 1`),
`kd-stratum --daemon-rpc http://127.0.0.1:39781 --miner-pd <pd> --bind 127.0.0.1:39784
--share-time 10`, xmrig with `algo: "rx/xkd"`, `"mode": "auto"`, 8 threads (CPUs 0–7), for
1 000 s. Release binaries of branch `randomx-v2` (Rust 1.96.1). The devnet minimum difficulty
(`POW_LIMIT`, ≈ 512 hashes per block) caps the share target, so every share is a block
candidate.

| check | result |
|---|---|
| xmrig self-test | `rx/xkd self-test passed (2368 ms)` |
| login / jobs | `use pool 127.0.0.1:39784`, jobs `diff 511 algo rx/xkd` |
| shares | **4 632 accepted, 0 `Bad hash`, 0 `Low difficulty share`**; rejected only `Block expired` (134, stale after a new tip) |
| blocks | height 0 → **2 802** in 1 000 s; bridge: 4 632 block candidates, 2 802 × `outcome="new-tip"` (every height), 1 830 × `side-branch` (more candidates at a height before the new job arrived); no warnings or errors in the bridge or daemon log |
| seed change | at height 2 113 (`RX_EPOCH + RX_LAG + 1`) the RandomX key changed: xmrig rebuilt the dataset (`seed 3b84f86f…`, 2.2 s) and kept mining |
| hash rate while mining | 2 410–2 466 H/s (xmrig 10 s / 60 s averages) |
| wallet | `kd-wallet-cli sync` with header PoW verification (light-mode RandomX v2 + commitment for all 2 802 headers): 148 s, 560 MB max RSS; balance 97.18 × 10^15 atomic units (94.79 spendable, 2.08 immature) |

So xmrig (its own RandomX v2 implementation), the bridge and the daemon (both the reference
library through `kd-pow`) and the wallet agree on RandomX v2 with the krado salt and on the
commitment as the value compared with the target.

Raw data: `docs/benchmarks/raw/mining-v2/` (`bench.txt`: all `kd-pow` bench runs with
`uptime`; the three xmrig benchmark logs; `xmrig-e2e.log.gz` without `new job` lines;
`kd-stratum.log.gz`, `kradod.log`, `wallet.log`, `config-e2e.json`).

## Earlier results: RandomX v1 (before D133)

Kept for reference: RandomX v1 and the v1 version of the `rx/xkd` patch (its light mode is no
longer supported, see above). Raw data in `docs/benchmarks/raw/mining/`.

End-to-end test of xmrig v6.26.0 + `contrib/xmrig/0001-rx-xkd.patch` against `kd-stratum` and a
devnet `kradod`, and xmrig's `rx/xkd` hash rate in light and fast RandomX mode.

**Machine:** the build server, a QEMU VM: Xeon E5-2695 v4 (Broadwell) 2.1 GHz, 36 vCPU, 1 NUMA
node, 16 MiB L3, 125 GB RAM, AES-NI + AVX2, Debian 13. The server was shared with other concurrent
builds: load average **47–57** during the runs, so all numbers are lower bounds and noisy.
**No huge pages** (`nr_hugepages` 0, `"huge-pages": false` / `--no-huge-pages`) and **no MSR
tweaks** (`rdmsr`/`wrmsr` off; the VM exposes no writable MSRs anyway): both are system changes
we do not make on the shared server. On a dedicated machine both increase RandomX speed.
xmrig: Release build, gcc 14.2, `-DWITH_OPENCL=OFF -DWITH_CUDA=OFF`, JIT, `auto:intel`
assembly, AVX2 Argon2/Blake2b. 8 mining threads (xmrig's auto-configuration for 16 MiB L3:
2 MiB of L3 per thread), pinned to CPUs 0–7. krado binaries: `cargo build --release -p
kd-node -p kd-stratum -p kd-wallet-cli -p kd-pow --bins` (Rust 1.96.1) of commit `historical-commit-039`.

### Hash rate

| mode | memory | `xmrig --bench` (8 threads) | while mining through `kd-stratum` (xmrig's 60 s average) |
|---|---|---|---|
| fast (dataset) | 2080 MiB dataset + 256 MiB cache | **1447 H/s** (1M hashes, 691 s) | 1.17–1.38 kH/s (first 10 s: 2.06 kH/s) |
| light (cache only) | 256 MiB cache | **265.6 H/s** (250K hashes, 941 s) | 187–296 H/s |

Fast mode is ≈ 5.4× light mode. The in-pool figures are lower than the benchmark
because on the devnet every hash was a block at the time (below; since D118 the devnet has a
minimum difficulty of ≈ 512 hashes per block), so the bridge verified ≈ 4–5 blocks/s with
light-mode RandomX on the same machine and xmrig switched jobs every ~0.2 s. Bench hash sums
(`rx/xkd` has no xmrig reference value, so they are not checked): fast 1M
`2281BCD20F4B3FB9`, light 250K `B2353360D931B61D`.

Other timings: the `rx/xkd` self-test (256 MiB Argon2d cache + two light-mode hashes) takes
0.70–0.92 s once at start-up; the fast dataset is built in 4.7–6.6 s (36 init threads); the
light cache in 0.7 s.

### End-to-end test

Setup (all on 127.0.0.1): `kradod --network devnet` (p2p 39480, RPC 39481, no built-in
miner), a new wallet (`kd-wallet-cli create`, `miner-pd --sub 1` → pd
`f1ceca2b…a92d4d76`), `kd-stratum --daemon-rpc http://127.0.0.1:39481 --miner-pd <pd>
--bind 127.0.0.1:39484 --share-time 10`, patched xmrig with the `contrib/xmrig/README.md`
config (`algo: "rx/xkd"`), first 7 min in light mode, then 5 min in fast mode (a first 1-minute
light run whose output was lost mined heights 1–215: xmrig wrote nothing to a redirected stdout, the
later runs use `log-file`).

| check | result |
|---|---|
| xmrig self-test | `rx/xkd self-test passed` in every run (light, fast, both benchmarks) |
| login / algo negotiation | `use pool 127.0.0.1:39484`, jobs `algo rx/xkd`; the bridge accepted the login |
| shares | light: 3 624 accepted; fast: 1 874 accepted. **0 `Bad hash`, 0 `Low difficulty share`, 0 `Invalid nonce`**. Rejected only `Block expired` (stale after a new tip: 242 in light, 89 in fast) and `Too many submits` (rate limit, below: 106 273 in light, 399 104 in fast) |
| blocks | height 0 → 1 789 (light) → 2 897 (fast); bridge log: 5 985 block candidates, 2 897 × `outcome="new-tip"` (= every height), 3 059 × `side-branch` (several shares at the same height before the new job arrived), 29 × HTTP `429` (daemon RPC connection limit; no other block rejection); no warnings or errors in the daemon log |
| seed change | at height 2 048 the RandomX key changed: xmrig rebuilt the dataset (`seed 097bf442…`, 6.6 s) and 1 470 further shares were accepted |
| coinbase → pd | wallet at height 1 789: total 62.053 × 10^15 atomic units (59.658 spendable, 2.083 immature); at height 2 897: total 100.476 × 10^15 (98.085 spendable, 2.079 immature): the matured coinbases (maturity 60) are spendable |

Every block the daemon accepted was mined by xmrig: the daemon ran without `--mine`.

**Devnet artefact.** The devnet target is the maximum (`get_info.target` = `0xff…ff`: the
devnet genesis time is in 2023, so ASERT has eased it to the limit), and the bridge never sets a
share target harder than the network target, so the share difficulty is 1 and *every* hash is
a share and a block. The bridge's submit rate limit (`--max-submits-per-sec` 10, bursts of 20)
refused the excess with `Too many submits` (such refusals of block
candidates do not count against the miner), the bridge and daemon handled ≈ 4–5 blocks/s, and
xmrig kept mining normally. On testnet/mainnet targets the share difficulty follows vardiff
and this does not happen.

### Raw data (`docs/benchmarks/raw/mining/`)

- `xmrig-light.log`, `xmrig-fast.log`: xmrig logs of the two mining runs with the `new job`
  and `Too many submits` lines removed (their counts are in the first lines).
- `xmrig-bench-fast.log`, `xmrig-bench-light.log`: the two benchmarks; `load.txt`: `uptime` before
  and after them.
- `kd-stratum.log.gz`, `kradod.log`, `wallet.log` (`sync` + `balance` after each run).
- `config-light.json`, `config-fast.json`: the xmrig configurations used.

Reproduce: build as in `contrib/xmrig/README.md`, then the commands above; benchmark with
`./xmrig --bench=1M --algo=rx/xkd --randomx-mode=fast --no-huge-pages --randomx-no-rdmsr
--randomx-wrmsr=-1 -t 8` (and `--randomx-mode=light --bench=250K`).
