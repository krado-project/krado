# xmrig for krado (`rx/xkd`)

`0001-rx-xkd.patch` adds the algorithm **`rx/xkd`** to stock [xmrig](https://github.com/xmrig/xmrig)
so it can mine krado through the Stratum bridge `kd-stratum` (`docs/testnet.md`, "Mining").
The patch is GPL-3.0-or-later like xmrig (`LICENSE-NOTE.md`); xmrig sources are not vendored here.

Pinned upstream: **xmrig v6.26.0**, commit `b2ca72480c58d197e18c885d9fc1a0c8d517e60a`.

## What the patch changes

| | |
|---|---|
| Algorithm | `rx/xkd` (alias `randomx/xkd`), id `0x72151262`, CPU threads profile `rx` (same as `rx/0`) |
| RandomX configuration | `RandomX_ConfigurationKrado` = xmrig's **RandomX v2** configuration `rx/2` (`RandomX_ConfigurationMoneroV2`: `ProgramSize = 384`, `Tweak_V2_CFROUND`, `Tweak_V2_AES`, `Tweak_V2_PREFETCH`, `Tweak_V2_COMMITMENT`) with only `ArgonSalt = "kradoRX\x01"` (8 bytes); spec D39, D133 |
| Proof-of-work value | as for `rx/2`: the commitment `Blake2b-256(blob ‖ hash)` is compared with the target and sent as `result`; the RandomX v2 hash is sent as `commitment` (`JobResult.h`: the `rx/2` extra-data path is enabled for `rx/xkd`). `kd-stratum` recomputes both |
| Nonce | the blob is the block header (259–331 bytes, varint fields, four 48-byte ids since D340/D344 and a 52-byte `state_root` since D372; below xmrig's unchanged `Job::kMaxBlobSize = 408`, the patch only adds the 8-byte minimum); the job's `seed_hash` is 32 bytes (`kMaxSeedSize`, spec 05 §5.5: the first 32 bytes of the seed block's id); the miner writes its 4-byte nonce at `blob_size − 8` and leaves the last 4 bytes (the bridge's extra nonce) alone; spec D54 |
| Self-test | before the first `rx/xkd` dataset is built, two RandomX v2 hashes and their commitments from `crates/kd-pow/tests/vectors.json` (seed `00..1f`, inputs `00..4f` and `ff`) are recomputed with a fast-mode VM on a temporary dataset for the test key (≈ 2.4 s on the build server with all cores; freed before the mining dataset is allocated), using the same dataset initialisation and JIT / AES / Blake2b code paths as mining. Log: `rx/xkd self-test passed`; on a mismatch `rx/xkd self-test FAILED … rx/xkd mining disabled` and no hashing starts |
| Fast mode only | xmrig v6.26.0 implements RandomX v2 only in its fast-mode JIT: its light-mode JIT keeps the v1 dataset-prefetch data flow (it computes `a57e1a97…` instead of upstream's `22ec6b86…` for the official `rx/2` test vector 1a; observed 2026-10-23) and its interpreter lacks the v2 AES mixing. So `rx/xkd` always allocates the dataset (`"mode": "auto"` never falls back to light mode) and refuses `"mode": "light"` (`rx/xkd needs RandomX fast mode … rx/xkd mining disabled`). This also affects stock `rx/2` light mode; it is an xmrig limitation, not a krado one (`kradod`'s light-mode verification uses the reference library) |
| Files | `Algorithm.{h,cpp}`, `randomx.{h,cpp}`, `RxAlgo.cpp`, `Rx.cpp`, `Job.{h,cpp}`, `JobResult.h` |

Every other RandomX constant was checked against `crates/kd-pow/randomx/src/configuration.h`
and is identical in xmrig's base configuration: Argon2 memory 262144 KiB, 3 iterations, 1 lane,
8 cache accesses, superscalar latency 170, dataset 2147483648 + 33554368 bytes, scratchpad
16384/262144/2097152, jump bits 8 / offset 8, 2048 iterations, 8 programs, all 30 instruction
frequencies, and the AES generator/hash keys (`aes_hash.cpp`); the program size is the v2 value
384 (`RANDOMX_PROGRAM_SIZE_V2`) and all four `Tweak_V2_*` are 1, exactly as in xmrig's `rx/2`.
xmrig computes the salt length with `strlen`; the salt has no NUL byte. The self-test hashes
were produced by the reference library that `kradod` links (`kd-pow`), so a passing self-test
shows that xmrig's independent RandomX v2 implementation (its own fork with its own JIT) agrees
with it on this configuration.

Only the CPU backend supports `rx/xkd` (no OpenCL/CUDA kernels): build with
`-DWITH_OPENCL=OFF -DWITH_CUDA=OFF`.

## Build

```sh
sudo apt install git build-essential cmake libuv1-dev libssl-dev libhwloc-dev   # Debian/Ubuntu
git clone --branch v6.26.0 https://github.com/xmrig/xmrig && cd xmrig
git rev-parse HEAD        # b2ca72480c58d197e18c885d9fc1a0c8d517e60a
git apply /path/to/krado/contrib/xmrig/0001-rx-xkd.patch
git apply /path/to/krado/contrib/xmrig/0002-no-donate.patch
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DWITH_OPENCL=OFF -DWITH_CUDA=OFF
make -j"$(nproc)"
./xmrig --version
```

The build uses xmrig's own CPU feature detection at run time (AES-NI, AVX2, SSE4.1 Blake2b,
JIT); no `-march` flags are needed. `./xmrig --bench=1M --algo=rx/xkd` runs the offline
benchmark (it also runs the self-test; there is no xmrig reference hash for `rx/xkd`, so the
benchmark's hash sum is not checked; see the huge-pages note below before running it as root).

## Run against `kd-stratum`

```sh
kd-wallet-cli -w miner.db --devnet miner-pd --sub 1               # {"sub":1,"pd":"…"}
kradod --devnet                                               # RPC 127.0.0.1:38481
kd-stratum --daemon-rpc http://127.0.0.1:38481 --miner-pd <pd> --bind 127.0.0.1:18484
./xmrig -c config.json
```

`config.json` (bridge on 127.0.0.1; huge pages and MSR tweaks off so xmrig changes no system
settings; see below):

```json
{
    "autosave": false,
    "donate-level": 0,
    "donate-over-proxy": 0,
    "randomx": {
        "mode": "auto",
        "1gb-pages": false,
        "rdmsr": false,
        "wrmsr": false
    },
    "cpu": {
        "enabled": true,
        "huge-pages": false,
        "huge-pages-jit": false
    },
    "opencl": false,
    "cuda": false,
    "pools": [
        {
            "algo": "rx/xkd",
            "url": "127.0.0.1:18484",
            "user": "x",
            "pass": "x",
            "nicehash": false,
            "keepalive": true,
            "tls": false
        }
    ]
}
```

- `algo` must be `rx/xkd`: xmrig then offers `rx/xkd` first in the login's `algo` list and the
  bridge refuses logins without it. `pass` is the bridge's `--password` if one is set; `user` is
  ignored (solo mining: every block pays the bridge's `--miner-pd`).
- `nicehash` must stay `false` (the bridge owns the last 4 nonce bytes, not the top byte).
- `randomx.mode`: `auto` or `fast`; `rx/xkd` always uses the 2 GiB dataset + 256 MiB cache (about
  2.3 GiB, plus a temporary 2 GiB for the start-up self-test). `light` is refused (see "Fast mode
  only" above).
- Thread count: xmrig's auto-configuration uses about one thread per 2 MiB of L3 cache; set
  `"cpu": {"rx": [0, 1, …]}` (CPU affinities) to override.
- **Donation:** `0002-no-donate.patch` sets xmrig's default and minimum donation level to 0 %
  (`src/donate.h`; project decision), so `"donate-level": 0` is honoured and xmrig never
  switches to its authors' pool (the startup banner shows `DONATE 0%`).
- **Huge pages / MSR:** with `huge-pages: true` and root rights xmrig reserves huge pages itself
  (it raises `nr_hugepages` under `/sys/…/hugepages/`, and the pages stay reserved after it
  exits) and with `wrmsr: true` it loads the `msr` module and rewrites CPU MSRs. Both speed up
  RandomX but change system settings; enable them only on a dedicated mining machine. The
  numbers in `docs/benchmarks/mining.md` were measured without either.
- **`--bench` does not take the settings of `config.json`** (observed with `-c config.json
  --bench=1M`: huge pages were enabled and reserved despite `"huge-pages": false`); pass them on
  the command line. Benchmark without system changes:
  `./xmrig --bench=1M --algo=rx/xkd --randomx-mode=fast --no-huge-pages --randomx-no-rdmsr --randomx-wrmsr=-1 -t 8`.
