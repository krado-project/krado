# Running krado

**Status:** pre-release software, not audited. Coins of the testnet and devnet have no value;
mainnet parameters are provisional (`spec/05-consensus.md`, `docs/state-of-project.md`). Every
command and flag below was checked against the `--help` output of the binaries built from
`main`.

What works today and what does not yet:

| | state on `main` |
|---|---|
| node, P2P (PQ TLS 1.3), Tor, mining (built-in, block template, Stratum, xmrig) | working |
| wallets (CLI, JSON-RPC, light wallet `krado-lite`), real STARK proofs, fee tiers, payment proofs | working |
| address checksum inside the jumbled encodings (full, deposit, viewing keys) | working (D103, D108) |
| short addresses and the on-chain registry | **removed** before the testnet (D132) |
| real epoch proofs (D65 epoch circuits, 29 pinned relations), `krado-aggregator`, positional payouts, pruning | working (S4, S5; costs after D390: `docs/benchmarks/epoch-q128.md` §7) |
| snapshot sync, `HISTORY` replay, `--state-only` | working (triggered once a claimed epoch is `PRUNE_DEPTH` deep) |
| aggregator overlay (several provers share one epoch; open or closed group) | working (`--overlay …` of `krado-aggregator`) |
| public testnet | **not launched:** genesis time, `H_btc`, `T_A` and the seed list are placeholders until the launch announcement (D15, `docs/testnet-launch.md`) |

## 1. Build

Requires Rust stable ≥ 1.88 (the project pins 1.96.1), `cmake`, a C/C++ compiler (vendored
RandomX) and Python 3 (only for the reference checkers).

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-stratum \
    -p kd-aggregator -p kd-p2pool --bins
# target/release: kradod, kd-wallet-cli, kd-wallet-rpc, kd-stratum, krado-aggregator,
# krado-p2pool (P2Pool, §6.5)
./scripts/check.sh            # optional: fmt, clippy -D warnings, all tests
```

- At startup `kradod` (and `kd-stratum`, `krado-p2pool`) probes the RandomX JIT by running its own executable
  as `kradod --rx-selftest` in a child process (a broken JIT, e.g. on a host that forbids W^X
  page changes, may crash it) and falls back to the slower interpreter if it fails. Run
  `kradod --rx-selftest` (as the only argument) yourself to check: it prints
  `rx-selftest: RandomX JIT ok` (or `… no RandomX JIT on this platform (interpreter ok)`) and
  exits with status 0, or exits non-zero / crashes if the JIT is broken. No separate helper
  binary is needed (kd-pow's stand-alone `rx-selftest` runs the same test, for development).
- Build with `RUSTFLAGS="-C target-cpu=native"` for the best proving and mining speed; the
  generic build proves about 4× slower single-threaded (`docs/benchmarks/circuit.md`).
- The light wallet `krado-lite` is a Cargo workspace of its own (§8.1); xmrig is built from
  upstream sources plus the patches in `contrib/xmrig/` (§6.4).
- **Network:** every program runs on the mainnet unless started with `--testnet` or `--devnet`
  (as Monero's; `--network mainnet|testnet|devnet` is the long form; spec 07 §7.16, D189). Until
  the mainnet launches they refuse it: `krado mainnet has not launched yet; run with --testnet
  (or --devnet)`. The examples below give the network explicitly.
- `<program> --version` prints the version and the git commit it was built from, e.g.
  `kradod 0.1.0 (3f2a9c41d0)` (`unknown` for a build outside a git checkout).

### 1.1 Release builds (`scripts/release.sh`)

Public split: this repository's release script builds the core programs only. The separate
krado-lite repository pins the exact core commit and has its own gates/source identity.
Use `docs/release-builder-boundary.md` for that boundary. The source-only Lite recipe does
not certify binaries; complete binary packaging and native platform/runtime/rebuild checks
remain open. Historical combined-tree measurements below are retained as measurements of
the recorded source, not proof that the new split artifacts have been built.

Release archives (D188) are built from a clean checkout: Linux x86_64 in two CPU flavours,
with `--arm64` Linux aarch64 (§1.4), with `--windows` Windows x86_64 (§1.2). macOS is not built:
it needs Apple's SDK, which a Linux build machine does not have (open item).

The Linux programs are **fully static executables** for `x86_64-unknown-linux-musl` (owner
decision 2026-11-16, D188): musl libc, libstdc++ and libgcc are linked in, the executables have
no program interpreter and need no shared library, so one tarball runs on every Linux
distribution, glibc- or musl-based, old or new (checked on Ubuntu 18.04, Ubuntu 20.04 and
Alpine userlands, below). The light wallet `krado-lite` is the exception: it loads the
system's OpenGL, X11 and Wayland libraries at run time, which a static program cannot do, so it
is linked dynamically against an old glibc (2.31: Debian 11, Ubuntu 20.04 and newer) with a
static libstdc++. The build needs a musl cross toolchain (C/C++ compiler for RandomX and
aws-lc, `libstdc++.a`, the linker driver), given by its command prefix, and for krado-lite
clang with a Debian 11 sysroot made by `scripts/glibc-sysroot.sh` (`docs/dependencies.md`):

```sh
rustup target add x86_64-unknown-linux-musl
T=/opt/toolchains                        # Bootlin's prebuilt musl toolchain, unpacked
export X86_64_MUSL_CROSS=$T/x86-64--musl--stable-2024.05-1/bin/x86_64-buildroot-linux-musl-
scripts/glibc-sysroot.sh amd64 $T/glibc-2.31-amd64   # once: Debian 11 packages, SHA256-pinned
export X86_64_GLIBC_SYSROOT=$T/glibc-2.31-amd64
scripts/release.sh                       # Linux x86_64: generic and x86-64-v3 (default)
scripts/release.sh --all-platforms       # and Linux aarch64 and Windows x86_64 (§1.2, §1.4)
scripts/release.sh --flavour all         # Linux x86_64: generic, x86-64-v3 and native
# dist/<version>-<git>/krado-<version>-<git>-linux-x86_64-{generic,v3}.tar.gz,
#   krado-…-linux-aarch64.tar.gz, krado-…-windows-x86_64-{generic,v3}.zip,
#   SHA256SUMS (of the Core release set)
```

| flavour (name tag) | `-C target-cpu` | for |
|---|---|---|
| `generic` (default) | `x86-64` (the x86-64 baseline) | every 64-bit x86 CPU |
| `x86-64-v3` (`v3`, default) | `x86-64-v3` (AVX2, BMI2, FMA; Intel Haswell / AMD Excavator and newer, ~2015) | most computers: faster provers and RandomX |
| `native` (opt-in) | `native` | aggregators and miners building on the machine that runs them: on one quiet 32-vCPU box with AVX-512 the transaction prover was 3.8–4.3× faster than a generic build at 12 threads and 5.9–6.2× on one thread (`docs/benchmarks/q128.md` §10), the epoch prover 5.5–6.2× (`docs/benchmarks/epoch-q128.md` §7.8); measured on that box only; not portable to other CPUs |

Each tarball holds `kradod`, `kd-wallet-cli`, `kd-wallet-rpc`, `kd-stratum`,
`krado-aggregator`, `krado-p2pool` (flat), a
short `README.md` (parts of this file), `BUILDINFO` (commit, toolchain, flags), the licences
(`LICENSE`, BSD-3-Clause, `LICENSE-RandomX` and `LICENSE-musl`, musl's MIT licence,
`contrib/licences/musl-COPYRIGHT`), `THIRD-PARTY-NOTICES` (every crate compiled in, its licence and the licence
texts its package carries; `scripts/third-party-notices.py`) and an inner `SHA256SUMS` for
its files. The outer `dist/<version>-<git>/SHA256SUMS` lists the archives after all configured
build checks have succeeded. Verify the outer signed set and the expected release identity
with independently authenticated trust material before using a release (D220;
`docs/release-verification.md`). The standalone `krado-lite` repository has a separate source and release identity.
Its packages pin the reviewed Core commit and may bundle the matching verified
`kradod` and `krado-p2pool` programs. The Core archive does not include Lite.

How it is built (reproducible as far as practical):

- the profile `dist` (root `Cargo.toml`): `release` with `debug = 0`, `strip = "debuginfo"`,
  `codegen-units = 16`, `lto = "thin"`; `--release` builds and the tests are unchanged;
- `cargo build --locked`, committed sources only (`--allow-dirty` builds a `-dirty` artifact),
  `SOURCE_DATE_EPOCH` = commit time of `HEAD`, `CARGO_PROFILE_RELEASE_DEBUG=0`,
  `KRADO_GIT_COMMIT` = the short commit (what `--version` prints);
- `--remap-path-prefix` (Rust) and `-ffile-prefix-map` (C/C++ via `CFLAGS`/`CXXFLAGS`) for the
  workspace (`/krado`), the target directory (`/target`), the cargo home (`/cargo`), the
  Rust sysroot and the cross toolchain (`/musl-toolchain`, `/glibc-toolchain`);
- the programs for `x86_64-unknown-linux-musl` with `-C target-feature=+crt-static` (static
  PIE, so the kernel loads them at a random address; aarch64 likewise, §1.4): the cross toolchain `$X86_64_MUSL_CROSS` (Bootlin `x86-64--musl--stable-2024.05-1`, GCC
  13.3, musl 1.2.5) compiles RandomX and aws-lc and drives the link; Rust's own musl objects
  (`libc.a` of musl 1.2.5, the C runtime start files, LLVM's libunwind) and the toolchain's
  `libstdc++.a` (kd-pow's build script links it statically on musl) are linked in, and
  `crates/kd-alloc` makes mimalloc the global allocator (musl's malloc slows the provers down
  under many threads, `docs/benchmarks/musl.md`). After the build `release.sh` checks every
  program and stops unless it is a static PIE: ELF type `DYN` with the `PIE` flag, no
  program interpreter, no `DT_NEEDED` entry, no text relocation;
- `krado-lite` for `x86_64-unknown-linux-gnu`: the build machine's clang with
  `--target=x86_64-linux-gnu --sysroot=$X86_64_GLIBC_SYSROOT/sysroot` (Debian 11: glibc 2.31,
  GCC 10's libstdc++) as C/C++ compiler and linker driver, rust-lld as the linker,
  `KRADO_STATIC_LIBSTDCXX=1` (static libstdc++); `release.sh` stops if it is not a PIE or needs
  a shared library other than glibc's, `libgcc_s` and the dynamic loader (the graphics libraries are loaded with
  `dlopen`);
- the toolchains' linker drivers (linker settings of the environment, e.g. clang + mold, are
  cleared); no compiler cache (`RUSTC_WRAPPER` is cleared, so sccache cannot hand out objects of another
  configuration); one target directory per platform and flavour
  (`target/dist-build/<platform>-<flavour>`, `--target-dir`);
- tarballs with sorted names, mtime = `SOURCE_DATE_EPOCH`, owner 0:0, fixed modes, `gzip -n`;
- a smoke test of the packed archives (`--no-smoke` skips it): `sha256sum -c`, every binary's
  `--help` and `--version` (which must name the commit), `kradod --rx-selftest`,
  `kd-stratum --rx-selftest` and `krado-p2pool --rx-selftest`; the `x86-64-v3`
  archives only on a CPU with the v3 features, aarch64 under qemu-user, Windows under wine.

Reproducibility: two clean builds of the same commit from different checkout paths on the same
machine and toolchain gave bit-identical tarballs for both flavours (measured while the
release also packed the since removed Qt GUI, D175; `docs/testing.md` "Release builds");
`native` binaries follow the build machine's CPU by design. The static musl builds
(2026-11-16, `generic` and aarch64, two checkout paths and target directories) gave
bit-identical programs; the tarballs differed only in `BUILDINFO`, which then listed the
build machine's paths (since then only the targets of the path remappings) and in
`krado-lite`, which depends on the workspace crates by path from outside its own workspace
(§1.2). The whole `--flavour all` run took
≈ 11 min on the previous build server (x86-64, 54 cores, 2026-10-22; then with the Qt GUI).

### 1.2 Windows builds (`scripts/release.sh --windows`)

The Windows x86_64 zips (one per flavour: `generic` and `x86-64-v3`, as on Linux) are cross-compiled on Linux for the Rust target
`x86_64-pc-windows-gnullvm` with [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) (clang,
lld, libc++, the UCRT; a portable tarball, nothing to install; tested with release `20261006`,
`llvm-mingw-20261006-ucrt-ubuntu-22.04-x86_64.tar.xz`, sha256
`5f9c6ed95b2d4bdb2869a488c5fd5857fbdabcf288a0aa3eb1da43f6a08d8ab4`):

```sh
rustup target add x86_64-pc-windows-gnullvm
LLVM_MINGW=/opt/llvm-mingw-20261006-ucrt-ubuntu-22.04-x86_64 \
    scripts/release.sh --windows --no-linux      # or with the Linux flavours: drop --no-linux
# dist/<version>-<git>/krado-<version>-<git>-windows-x86_64-{generic,v3}.zip, SHA256SUMS
```

- The zip holds one directory with `kradod.exe`, `kd-wallet-cli.exe`, `kd-wallet-rpc.exe`,
  `krado-aggregator.exe`, `krado-p2pool.exe`, `kd-stratum.exe`,
  `README.txt` (§1.3), `BUILDINFO.txt`,
  the licences (`LICENSE.txt`, BSD-3-Clause; `LICENSE-RandomX.txt`), `THIRD-PARTY-NOTICES.txt`
  and `SHA256SUMS`. `kd-wallet-rpc.exe`
  is there for the Windows aggregator's per-epoch payout addresses (§7) and services, as Monero
  ships `monero-wallet-rpc.exe` (owner decision 2026-11-15); its token file gets an explicit
  owner-only ACL (as Monero's `private_file`).
- Every `.exe` carries the krado icon (`assets/logo/krado.ico`, 16–256 px) and a version
  resource (file properties: product krado, the version and commit), compiled by llvm-mingw's
  `x86_64-w64-mingw32-windres` in `crates/kd-buildinfo` (the build needs it in `PATH`, or
  `KRADO_WINDRES`).
- Flags: `-C target-cpu=x86-64` or `x86-64-v3` (the flavour), `-C target-feature=+crt-static`
  (libunwind static) and a static libc++ (kd-pow's build script), so the executables load only
  DLLs of Windows itself (`KERNEL32`, `ADVAPI32`, `ntdll`, the UCRT `api-ms-win-crt-*`, …;
  Windows 10 or later); symbols stripped (`CARGO_PROFILE_DIST_STRIP=symbols`), no link
  timestamp in the PE header (`-Wl,--no-insert-timestamp`), the same `--remap-path-prefix` /
  `-ffile-prefix-map` set plus the llvm-mingw directory (`/llvm-mingw`), and the zip written
  with sorted names, fixed timestamps and attributes.
- RandomX builds through CMake with the GNU assembler sources (as on Linux); its JIT works on
  Windows (`VirtualAlloc` / `VirtualProtect`). Large pages are not used (as on Linux).
- The smoke test runs every `.exe --help` and `--rx-selftest` of `kradod.exe`,
  `krado-p2pool.exe` and `kd-stratum.exe` under wine when `wine` is
  installed (`WINEPREFIX` defaults to `<target dir>/wineprefix`, never `~/.wine`).
- Reproducibility (clean target directories): two builds of the same commit from different
  checkout paths gave bit-identical `kradod.exe`, `kd-wallet-cli.exe` and
  `krado-aggregator.exe`; in the historical combined checkout `krado-lite.exe` was bit-identical
  only between builds from the same path. That checkout used path-based wallet dependencies, and cargo
  puts their absolute paths into its metadata hashes (the same holds for the Linux
  `krado-lite`). A rebuild into a used target directory gave a different `kd-wallet-cli.exe`, so
  compare clean builds only.
- Development builds: the same target with `CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang`
  and `RUSTFLAGS="-C target-feature=+crt-static"` (otherwise the programs need `libunwind.dll`
  from llvm-mingw next to them).

### 1.3 Windows usage

Unpack the zip (Explorer "Extract all", or PowerShell below) and run the programs from
PowerShell; `kradod.exe`, `kd-wallet-cli.exe`, `kd-wallet-rpc.exe`, `krado-aggregator.exe`,
`krado-p2pool.exe` and `kd-stratum.exe` are console programs with the same options as on Linux
(§2–§7). The default
data directory is `%LOCALAPPDATA%\krado` (spec 07 §7.15, D180): `kradod.exe` keeps its data in
`%LOCALAPPDATA%\krado\<network>`, and `kd-wallet-cli.exe` / `kd-wallet-rpc.exe` without `-w`
open `%LOCALAPPDATA%\krado\<network>\wallet.db`; files in the user profile are readable only
by the user (and administrators) through the profile's default permissions. The wallet RPC's
bearer token file (`<wallet>.rpc-token`) is created with an explicit access list that grants
the current user alone (nothing inherited from the folder), as Monero's `private_file`.

Authenticate the expected release and outer archive digest before running these commands
(`docs/release-verification.md`). The inner per-file hashes check extraction, not authenticity.

```powershell
Expand-Archive .\krado-<version>-<git>-windows-x86_64-v3.zip -DestinationPath $env:USERPROFILE\krado-bin
cd $env:USERPROFILE\krado-bin\krado-<version>-<git>-windows-x86_64-v3   # or -generic
Get-FileHash -Algorithm SHA256 *.exe          # compare with SHA256SUMS
.\kradod.exe --rx-selftest                    # rx-selftest: RandomX JIT ok
# A wallet and a mining destination (pd) on the devnet (%LOCALAPPDATA%\krado\devnet\wallet.db)
$env:KD_WALLET_PASSWORD = "<password>"        # or type it at the prompt
.\kd-wallet-cli.exe --devnet create
.\kd-wallet-cli.exe --devnet miner-pd --sub 1

# Node with the built-in miner (light mode, 256 MiB), joining a devnet node; Ctrl-C stops it
.\kradod.exe --devnet --exclusive-peer <host>:38480 `
    --mine --miner-pd <pd> --mining-light --mining-threads 2
.\kd-wallet-cli.exe --devnet sync    # second window
.\kd-wallet-cli.exe --devnet balance
```

- A private devnet (§9.1) needs the same `--genesis-time`, `--genesis-btc-hash` and
  `--initial-difficulty` on `kradod.exe`, `kd-wallet-cli.exe` and `krado-lite.exe`.
- `--p2p-bind 0.0.0.0:<port>` (inbound peers) makes Windows Defender Firewall ask for
  permission; the RPC stays on 127.0.0.1.
- Stop the node with Ctrl-C (graceful shutdown, at most 60 s; a second Ctrl-C stops it at
  once). Closing the console window ends it without the graceful shutdown; the database is
  transactional, the next start continues from the last committed block.
- `kradod.exe` checks the RandomX JIT itself at startup (`kradod.exe --rx-selftest` in a child
  process); if that fails it mines and verifies with the slower RandomX interpreter.

`krado-lite.exe` (§8.1) is a window program without a console: start it by double-click
(the testnet until the mainnet launches, D189) or from PowerShell with options. Its settings file is
`%APPDATA%\krado-lite\settings.json`, its default wallet directory
`%USERPROFILE%\krado\wallets`. Its *mining* tab (§8.1) starts `kradod.exe` (Tor only) and
`krado-p2pool.exe` from the same directory without console windows in P2Pool mode and mines in
`krado-lite.exe` itself; Windows Defender may flag it as a coin miner. As a window program its
`--help` text (and an error about the
options) reaches PowerShell only through a pipe:

```powershell
.\krado-lite.exe --devnet --node http://127.0.0.1:38481
.\krado-lite.exe --devnet --tor --node http://<name>.onion:38481   # Tor daemon / Expert Bundle, port 9050
.\krado-lite.exe --proxy socks5h://127.0.0.1:9150                  # Tor Browser running
.\krado-lite.exe --help | Out-String
```

### 1.4 Linux ARM64 builds (`scripts/release.sh --arm64`)

The Linux aarch64 tarballs (`krado-…-linux-aarch64.tar.gz`, `krado-lite-…-linux-aarch64.tar.gz`;
ARMv8-A, e.g. a Raspberry Pi 4 or 5 with a 64-bit OS, Ampere or AWS Graviton servers) are
cross-compiled as on x86_64 (§1.1): the programs static for `aarch64-unknown-linux-musl` with a
musl cross toolchain (`AARCH64_MUSL_CROSS`, default `aarch64-linux-musl-`; tested with Bootlin's
`aarch64--musl--stable-2024.05-1`, GCC 13.3, musl 1.2.5), krado-lite for
`aarch64-unknown-linux-gnu` with clang and the Debian 11 arm64 sysroot of
`scripts/glibc-sysroot.sh arm64` (`AARCH64_GLIBC_SYSROOT`; glibc 2.31; `docs/dependencies.md`):

```sh
rustup target add aarch64-unknown-linux-musl aarch64-unknown-linux-gnu
T=/opt/toolchains
scripts/glibc-sysroot.sh arm64 $T/glibc-2.31-arm64
AARCH64_MUSL_CROSS=$T/aarch64--musl--stable-2024.05-1/bin/aarch64-buildroot-linux-musl- \
AARCH64_GLIBC_SYSROOT=$T/glibc-2.31-arm64 \
    scripts/release.sh --arm64 --no-linux    # or with the x86_64 builds: drop --no-linux
```

- The same programs, profile, static linking, allocator and path remappings as on x86_64, no
  `-C target-cpu` (ARMv8-A). Static PIE as on x86_64: Rust's `aarch64-unknown-linux-musl`
  target links `+crt-static` programs as static non-PIE executables (its target specification
  does not enable static PIE, unlike `x86_64-unknown-linux-musl`'s), so `release.sh` links them
  through `scripts/static-pie-cc`, which turns rustc's link command into the x86_64 one
  (`-static-pie`, musl's self-relocating start file `rcrt1.o`, `crtbeginS.o`/`crtendS.o`; the
  code is position-independent already) and fails on any other command; the same checks as on
  x86_64 (§1.1) then confirm a static PIE. RandomX builds with its ARM64 JIT (`-march=armv8-a+crypto`; the AES
  instructions are chosen at run time, so CPUs without the crypto extension, e.g. the Raspberry
  Pi 4's, use software AES).
- krado-lite's `README.md` names the oldest glibc it needs (that of the toolchain's sysroot or
  older).
- Smoke test under qemu-user when `qemu-aarch64` is in `PATH` (or `QEMU_AARCH64`; krado-lite with
  the Debian sysroot, `-L`): `--help`, `--version` and `--rx-selftest`, which runs
  the ARM64 JIT. The speed of mining and proving on real ARM64 hardware is not measured.

## 2. Node (`kradod`)

```sh
kradod --testnet --p2p-bind 0.0.0.0:28480 --peer <host:28480>
```

| network | P2P port | RPC port (loopback) | epoch length | `PRUNE_DEPTH` |
|---|---|---|---|---|
| mainnet | 18480 | 18481 | 720 blocks | 1 440 |
| testnet | 28480 | 28481 | 720 | 1 440 |
| devnet | 38480 | 38481 | 20 | 100 |

- The network: `--testnet`, `--devnet` or `--network <name>`; without them the mainnet, which
  kradod refuses until its launch (spec 07 §7.16, D189). `--print-rpc-fingerprint` and
  `--rotate-rpc-key` work on every network.

- Data lives in `<datadir>/<network>/node.db`. `--datadir` (also `--data-dir`) defaults to one
  directory per user (spec 07 §7.15, D180, as Monero's `~/.bitmonero`): `~/.krado` on Linux and
  macOS, `%LOCALAPPDATA%\krado` on Windows; the start log names the directory in use. The
  network's directory is kept `0700` and `node.db` `0600` (they hold the node's own
  transactions; wider permissions are tightened with a warning). A data directory of an older
  release (`./krado-data`) is not moved: kradod names it at startup; move it or give
  `--datadir ./krado-data`. The database records its schema version: an older one is upgraded
  in place (logged), a newer one or one of another network, genesis or parameter set is
  refused with a message instead of being misread. Only one kradod can use a data directory
  at a time.
- Stopping: SIGINT / SIGTERM shut down cleanly within 60 s; a second signal stops at once
  (every database commit is durable). A node whose internal state is broken by a bug (a panic
  while it held its core lock) exits with status 70 instead of running on without processing
  blocks: run it under a supervisor that restarts it (systemd `Restart=on-failure`).
- `--p2p-bind` and `--rpc-bind` default to 127.0.0.1 and the network's port: give
  `--p2p-bind 0.0.0.0:<port>` to accept inbound peers.
- `--peer host:port` (repeatable) gives the first peers; addresses are then learned from the
  network. While the node has no verified address it asks one of the release's built-in seeds
  (`kd_node::seeds`, D127, D178: IP and `.onion` entries; onion seeds only with `--tor-proxy`,
  clearnet seeds also with `--tx-proxy-only` (blocks come only from clearnet, D380), through
  Tor with `--tor-only`)
  for addresses and disconnects, as Monero does; a configured `--peer` does not turn that off,
  `--exclusive-peer host:port` (connect to these peers only) does (`--no-seeds` was removed
  and is refused). The lists are **empty** until a network is launched, so give `--peer` for
  now. The address books, bans and anchors are kept in `<datadir>/<network>/p2p-*.dat`.
- The testnet uses the mainnet values except its own `network_id`, a placeholder genesis time
  (1 800 000 000 = 2027-01-15), a placeholder genesis Bitcoin hash, and its own difficulty (spec
  05 §5.1): the ASERT anchor `T_A = ⌊MAX_TARGET / N⌋` from the launch miners' measured hash rate
  (D146; until measured `N = 2^22`) and a minimum difficulty `POW_LIMIT = ⌊MAX_TARGET / ⌊N/16⌋⌋`
  (D147; the mainnet has no floor). A public testnet needs the genesis values and `N` fixed first.
  Block timestamps must follow the genesis time, so before that date no testnet block can be
  mined (the built-in miner waits). Until then use a devnet (§9). The launch procedure is in
  `docs/testnet-launch.md`.
- At startup the daemon prints the network's genesis block id (`kradod: <network> genesis
  <hex>` on stderr and in the log): every binary of one network must print the same id.
- The node verifies every transaction proof with the STARK verifier (on one thread 39 ms per 2→2
  and 49 ms per 8→2 proof, measured with the default x86-64 target on a quiet 32-vCPU x86-64 box
  with AVX-512, 256 GB, shared, load average 7–10, `docs/benchmarks/q128.md` §10) and every header's
  RandomX proof of work (light mode, ≈ 256 MiB). Transport is TLS 1.3 with the post-quantum group
  `X25519MLKEM768` only.
- `--ban-prefix-v4` (default 32) / `--ban-prefix-v6` (default 64) set how wide a ban is.
- Logs go to stderr (`RUST_LOG=info|debug`). Stop with SIGTERM / Ctrl-C (graceful shutdown).
- Bandwidth: a block is announced as a compact block of a few KB when the transactions are
  already relayed; each transaction travels once per node with its proof (2→2 473 742–487 730
  bytes, 8→2 575 190–590 530 bytes in the D48 sample of `docs/benchmarks/q128.md` §9). Per-day
  figures and the relay design: `docs/design/pq128-propagation.md` §1, §3.

### 2.1 Node roles

Every node advertises its roles as service bits (spec 06 §6.2, §6.9):

| role | who | keeps / serves |
|---|---|---|
| `FULL` | every node | validates every block above its base with witnesses |
| `SNAPSHOT` | every reference node | snapshots of the last claimed epoch boundaries (state `σ`, note frontier, maturity queue, nullifier chunks) and the chain proofs |
| `HISTORY` | default, once the node holds and has replayed every permanent body from genesis | serves the permanent bodies |
| `ARCHIVE` | `--archive` | every witness and epoch proof (implies `HISTORY`); never syncs from a snapshot |
| `ONION` | with `--tor-proxy` | reachable over Tor |

`--state-only` drops `HISTORY`: the node keeps headers, the state, the snapshots it serves and
the blocks above its snapshot base, and deletes the bodies at or below the base (the base moves
up with later claimed boundaries). A default node prunes the witnesses and epoch proofs of
epochs whose claim is `PRUNE_DEPTH` blocks deep (spec 05 §5.10).

### Staging archive recovery when a snapshot is unavailable

If `resync` remains set and the log says recovery is blocked, do not delete or overwrite the
existing node directory. With a peer retaining the required witnesses and proofs, prepare a
separate archive sync to a height and block id checked independently of that peer:

```sh
python3 -I scripts/stage-archive-recovery.py \
  --kradod /trusted/kradod --network testnet \
  --stage /existing/private-parent/new-archive-stage \
  --peer "$ARCHIVE_ONION_ENDPOINT" --tor-proxy 127.0.0.1:9050 \
  --height "$CHECKED_HEIGHT" --id "$CHECKED_BLOCK_ID"
```

The parent must already exist and the stage directory must not exist. Use enough disk for a
full unpruned database. The tool starts the archive daemon in `--archive-outbound-only` mode
(D284): it connects only to the explicit peers, starts neither P2P listener, and binds its control
RPC to loopback. It does not mine or turn the supplied peer's tip into an independent anchor.
After a stable, synchronized RPC observation with no snapshot base and a verified matching
anchor it stops the daemon. A second invocation reopens only the staged database without
networking and checks the anchor, configured checkpoints and minimum chain work (D252).
`candidate.json` identifies the reopened tip and work and includes the staged database
SHA-256 and `active: false`. The inspector hashes the checked file on its existing handle
at close, while the database lock is still held. The helper confirms that the staged path
still has the same digest before publishing the receipt (D291); those are two streaming
reads of the stopped database. The tool makes this name visible only after a complete private
write and flush, and never replaces an existing receipt (D282). If data is unavailable, the
source disagrees with the anchor, the one-block RPC reply exceeds the local read limit, or a
child fails, keep the private logs and the existing node database. No candidate is activated.

This observation is not an automatic choice of the best chain or a swap receipt. Before any
operator-approved cutover, recheck the selected branch, current tip and checkpoints, verify
the staged database hash, and preserve the old database and local metadata. Replacement of a
live database and automatic archive recovery are outside this helper (D251).

### 2.2 Sync

1. Headers first, with every header rule (including the economic ones).
2. If some block above the node's tip may already have pruned witnesses on honest nodes (a claim
   of its epoch is `PRUNE_DEPTH` deep on the best header chain; D91), the node verifies the
   latest chain proof against the headers, downloads the state snapshot of that epoch boundary
   from `SNAPSHOT` peers (manifest first, then nullifier chunks, each verified on
   arrival against `state_root`), installs it as its **base** and validates the blocks after it
   with their witnesses. Otherwise (the normal case today, see the status table) it downloads
   every block with its witnesses from genesis.
3. A `HISTORY` node then downloads the bodies below its base from `HISTORY` peers in the
   background and replays them natively; a failing block is invalid however deep.

Status in `get_info`: `base` (`{height, id, epoch}` of the snapshot boundary, or null),
`history` (`complete`, `running` with `history_replayed`, `off` for `--state-only`, `failed`
with `history_invalid`), `state_only`, `resync` (the best chain forks below the base),
`epochs_proven`, `proof_lag` and `proof_lag_warning` (more than 3 epochs unproven).
`get_blocks` marks blocks at or below the base `verified: false` until the replay has checked
them, and stops before the first block whose body the node does not hold.

### 2.3 Tor

Tor is the only anonymity network (I2P support was removed, D139).

- `--tor-proxy 127.0.0.1:9050` (outbound through Tor; onion peers with
  `--onion-peer <name>.onion[:port]`), `--onion-bind 127.0.0.1:<port>` for the inbound
  connections of the local onion service (point `HiddenServicePort` in torrc there).
- What travels over Tor (D380): connections to onion peers and through the node's onion
  service (the Tor zone) carry only the handshake, keep-alive, onion-address gossip and
  Dandelion++ **stem** transactions. Blocks, headers, witnesses, snapshots, history and fluff
  announcements travel only over clearnet-zone connections (direct, through `--proxy`, or
  through Tor exits with `--tor-only`). A node with onion peers but no clearnet peer cannot sync
  and logs a warning.
- `--tx-proxy-only`: own transactions leave only through Tor: the stem relays are onion peers
  (outbound Tor-zone connections), never a clearnet peer. When the embargo of an own transaction
  expires it is sent again on the stem through another onion peer (not fluffed), until it comes
  back from clearnet or in a block; with no onion peer it is held.
- `--tor-only` (D174, needs `--tor-proxy`): **every** outbound connection goes through Tor
  (onion peers, and clearnet peers, seeds and feelers through Tor exits), none directly; no
  clearnet listener (`--p2p-bind` must be loopback or unset; the default is loopback); implies
  `--tx-proxy-only`. Peers see Tor exits, never the node's IP address. Blocks arrive over the
  exit connections; own transactions need onion peers. Allowed on every network (krado-lite
  starts its node this way, §8.1):

  ```sh
  kradod --testnet --tor-proxy 127.0.0.1:9050 --tor-only
  ```
- `--proxy <host:port>` (D381): a plain SOCKS5 proxy for the outbound clearnet connections
  (configured peers, learned addresses, seeds). They stay clearnet connections with clearnet
  rules; inbound connections are unaffected. It hides the node's IP from the peers it dials,
  not from the proxy, which sees the peer list and the timing (the content stays under the
  post-quantum TLS). Not anonymity. Refused with `--tor-only` and when equal to `--tor-proxy`.
- A node needs at least one outbound peer to broadcast its own transactions (an onion peer
  with `--tx-proxy-only`); without one it holds them in the Dandelion++ stem pool.

**Onion service with per-client limits** (spec 06 §6.8, D137). Every connection of an onion
service reaches the node from the local Tor daemon (127.0.0.1). With
`HiddenServiceExportCircuitID haproxy`, Tor sends a PROXY header with the connection's
rendezvous circuit first, and the node limits and bans each circuit (about one per client)
instead of treating all onion clients as one:

- `--onion-bind 127.0.0.1:<port> --onion-circuit-id`: P2P; at most 2 connections and 4
  pending handshakes per circuit (16 onion connections in all), bans apply to the circuit (for
  at most 1 h);
- `--rpc-onion-bind 127.0.0.1:<port> --rpc-allow-host <name>.onion`: a second RPC listener for
  the service, with the limits of a public RPC (§2.4) per circuit; `--rpc-bind` stays a trusted
  local listener for your own tools and is not exposed through Tor.

Both listeners must be loopback addresses (whoever connects could claim any circuit) and every
connection to them must carry Tor's header: since the export is set per `HiddenServiceDir`, a
service that exports circuit ids must point all its ports at listeners that expect them. Tor's
own defences limit the streams of one circuit and make new circuits expensive under load.
Ready-to-paste torrc for a testnet node (devnet: 38480 / 38481 and other local ports; Tor 0.4.8
or later, whose `pow` module `tor --list-modules` shows):

```
HiddenServiceDir /var/lib/tor/krado-node/
HiddenServicePort 28480 127.0.0.1:28490
HiddenServicePort 28481 127.0.0.1:28492
HiddenServiceExportCircuitID haproxy
HiddenServiceMaxStreams 16
HiddenServiceMaxStreamsCloseCircuit 1
HiddenServicePoWDefensesEnabled 1
```

and the matching node options:

```sh
kradod --testnet --tor-proxy 127.0.0.1:9050 \
    --onion-bind 127.0.0.1:28490 --onion-circuit-id \
    --rpc-onion-bind 127.0.0.1:28492 --rpc-allow-host <name>.onion
```

`<name>.onion` is in `/var/lib/tor/krado-node/hostname`. `HiddenServiceMaxStreams 16` with
`HiddenServiceMaxStreamsCloseCircuit 1` tears down a circuit that opens more than 16 streams at
once (above the node's own 2 P2P + 8 RPC connections per circuit); `HiddenServicePoWDefensesEnabled
1` makes clients solve a puzzle whose difficulty Tor raises only while the service is
overloaded (`HiddenServicePoWQueueRate` / `HiddenServicePoWQueueBurst` keep their defaults).
Optionally `HiddenServiceEnableIntroDoSDefense 1` adds rate limits at the introduction points.
A node started with these options but without `HiddenServiceExportCircuitID` refuses every
onion connection and logs a warning.

**Public onion node** (spec 06 §6.8, D140). To be found by other nodes, give the node its own
P2P onion address, `--onion-address <name>.onion:28480` (the `HiddenServicePort` of P2P; port
required, needs `--onion-bind`, `--tor-proxy` and `--onion-circuit-id` with
`HiddenServiceExportCircuitID haproxy` in torrc: kradod refuses an own onion address without
circuit ids, so that every client of a published service is limited and banned per circuit).
The node then names it in `Hello` and first
in its `Peers` replies on connections over Tor only (to or from onion services), never over
clearnet, and every node relays it once it has verified it by a completed handshake (short
"feeler" connections every 2 min). With the torrc above:

```sh
kradod --testnet --tor-proxy 127.0.0.1:9050 \
    --onion-bind 127.0.0.1:28490 --onion-circuit-id \
    --onion-address <name>.onion:28480 \
    --rpc-onion-bind 127.0.0.1:28492 --rpc-allow-host <name>.onion \
    --tx-proxy-only --p2p-bind 127.0.0.1:28480
```

`--tx-proxy-only` and a loopback `--p2p-bind` keep the node's own transactions and listener
off clearnet (`--tor-only` also its outbound connections); a node
that also accepts clearnet connections still never sends its onion address next to an IP
address. Learned onion addresses are dialled only through `--tor-proxy`. The node's outbound
peers learn its onion address from its `Hello`; they are also the first hops of its own
transactions, so a wallet that wants its transactions unlinked from a public onion service
uses a node without `--onion-address`.

### 2.4 Node RPC

JSON-RPC 2.0 over HTTP/1.1 (no WebSocket, no HTTP/2), plain HTTP on loopback and beyond
loopback **post-quantum TLS only** (§2.6, spec 06 §6.11). It has **no authentication** of
clients. Trust follows the **listener** (D176, as monerod's `--rpc-bind-port` and
`--rpc-restricted-bind-port`):

- the **trusted RPC** `--rpc-bind` (default `127.0.0.1` and the network's port): every method
  below, no per-client limits — for kd-stratum, the aggregator, krado-p2pool, kd-wallet-rpc and
  wallets on the node's host. A non-loopback `--rpc-bind` is refused unless
  `--confirm-external-bind` (as monerod's): it then serves **every method to everyone who can
  reach it** (TLS beyond the host); keep it behind a firewall;
- the **restricted RPC** `--rpc-restricted-bind <address:port>` (off by default) and the onion
  RPC listener `--rpc-onion-bind` (§2.3, D137): only the methods marked "restricted" below (what
  a light wallet needs) and the per-client limits, for **every** client — also one on the node's
  own host; the others answer "method not found". Light wallets and `--public-rpc` use these.

Plain HTTP to a trusted listener, and every request to a loopback listener, needs a `Host` of
`localhost`, `127.0.0.1`, `[::1]` or a name given with `--rpc-allow-host`. Do not point an onion
service at the trusted RPC; use `--rpc-onion-bind`. `--rpc-allow-public` was removed: use
`--rpc-restricted-bind` (or, for a trusted RPC beyond loopback, `--confirm-external-bind`).

Requests with an `Origin` header (web pages) are refused. Request bodies are limited per method:
`submit_block` up to the largest block valid now (`max_rpc_body` in `get_info` on the trusted
RPC), `send_raw_transaction` about 1.45 MB,
`submit_epoch_proof` about 7.9 MB, `get_block_template` 4 MiB, everything else (and batches) 64 KiB;
the `method` member must come before `params`. A request may hold at most 1 024 JSON values (64
for the submit methods) and a batch 16 calls; 16 requests in progress per listener. Restricted
RPC clients (per IPv4 address, IPv6 /64 or Tor circuit): at most 3 connections and 3 requests in
progress (100 connections in total; beyond: the connection is closed, the request gets HTTP 429);
the TLS handshake and the first request's headers within 10 s of connecting, later request headers
within 10 s (an idle keep-alive connection is closed after 10 s); request bodies at 16 KiB/s or
faster after 10 s; responses read at 16 KiB/s or faster after 10 s (30 s without progress closes
the connection); `get_blocks` and `get_mempool` within a read budget of 64 MiB refilled at
4 MiB/s (error −32006 with the wait), `get_blocks` at most 8 MiB per answer and without epoch
proofs by default.

| method | | |
|---|---|---|
| `get_info` | height, tip, target, `G`, mempool size, note count, `max_rpc_body`, sync status (§2.2), `target_height`, `synchronized`, `min_accept_tier`, peer counts | restricted |
| `get_fee_info` | anchor height and `F_min`, implied fee of plain 2→2 / 8→2 per tier, `min_accept_tier`, mempool fill | restricted |
| `get_blocks {from, count, epoch_proofs?}` | permanent block data (≤ 500 per call) with `σ_h` (160 B) | restricted |
| `send_raw_transaction {tx, witness}`, `get_mempool`, `get_f_min {height}` | wallets | restricted |
| `get_public_nodes {limit?}` | up to `limit` (≤ 100, default 32) public RPC endpoints of other nodes, for light wallets (D136); each listener answers from its network zone (D177): the onion listener onion endpoints only, the restricted RPC IP endpoints only, the trusted RPC both | restricted |
| `get_block_template`, `check_template_header {header}`, `submit_block` | mining (§6.2), P2Pool | trusted |
| `get_witnesses {id}` | the witnesses of a block, if not pruned | trusted |
| `get_epoch_info {epoch, y?}`, `get_pending_epoch_proof {epoch}`, `get_epoch_manifest {epoch}`, `get_block_statements {id}`, `submit_epoch_proof {object}` | aggregation | trusted |
| `get_net_stats` | traffic counters, per message type and per peer | trusted |

`get_epoch_info.agg` is the currently unclaimed aggregator accrual, expressed as a
string in atomic units. For a running epoch it is the amount accrued so far. For a
claimed or future epoch it is `"0"`; check `claimed` rather than interpreting zero
as an empty historical payout. The paid amount is recorded by the claim's coinbase,
not by `agg` (06 §6.11).

```sh
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_info"}' http://127.0.0.1:28481
```

### 2.5 Public RPC for light wallets (D136, D162)

A node that serves its RPC to light wallets advertises it to its peers, who pass it on, and
wallets find it through `get_public_nodes` (spec 06 §6.8). The public network is reached over
Tor, so the usual setup is the onion service of §2.3, whose RPC port forwards to the onion RPC
listener `--rpc-onion-bind` (per-circuit limits, D137):

```sh
# torrc as in §2.3 (HiddenServicePort 28481 127.0.0.1:28492, HiddenServiceExportCircuitID
# haproxy, HiddenServiceMaxStreams, the onion-service PoW defence)
kradod --testnet --tor-proxy 127.0.0.1:9050 \
    --onion-bind 127.0.0.1:28490 --onion-circuit-id \
    --rpc-onion-bind 127.0.0.1:28492 \
    --public-rpc <56 chars>.onion:28481
```

A clearnet public node serves light wallets on a restricted port (the trusted `--rpc-bind` stays
on loopback for local tools):

```sh
kradod --testnet --p2p-bind 0.0.0.0:28480 \
    --rpc-restricted-bind 0.0.0.0:28489 --public-rpc <your IP>:28489
```

`--public-rpc host:port` takes an `.onion` name (needs `--rpc-onion-bind`, which serves it, and
`--tor-proxy` or `--onion-bind`) or an IP address (needs a non-loopback
`--rpc-restricted-bind`, which serves it, a non-loopback `--p2p-bind` and no `--tx-proxy-only`);
no DNS names. The
endpoint is sent only over connections of its own network (an onion endpoint only over Tor),
never over clearnet, together with the fingerprint of the RPC key that serves it (the onion
key for an onion endpoint, the clearnet key for an IP endpoint; D162); wallets use an endpoint
only with its fingerprint. The onion name of the endpoint is an accepted `Host` of the onion RPC
listener (no `--rpc-allow-host` needed for it); the trusted `--rpc-bind` is never advertised.

### 2.6 RPC over post-quantum TLS (D158–D163)

Every RPC client that is not on the node's own host talks TLS 1.3 with the hybrid key exchange
`X25519MLKEM768`, 256-bit cipher suites only, and an **ML-DSA-65** server key (spec 06 §6.11).
There is no switch to turn it off:

- `--rpc-restricted-bind` (and a trusted `--rpc-bind` beyond loopback with
  `--confirm-external-bind`) serves TLS with the **clearnet key**
  `<datadir>/<network>/rpc-key-clearnet.p8`; on the same port, plain HTTP is still served to
  loopback sources (with that listener's methods: the restricted RPC stays restricted); any other
  plain-HTTP client gets `403` with a hint to use `https://`;
- `--rpc-onion-bind` serves TLS only, after Tor's PROXY header, with the separate **onion key**
  `rpc-key-onion.p8` (one key for both would link the onion service to the IP address);
- a loopback `--rpc-bind` stays plain HTTP (kd-stratum, the aggregator, kd-wallet-rpc and SSH
  tunnels keep working unchanged).

Each key is created at the first start that needs it (mode `0600`). Back the key files up: a
lost or replaced key looks like an attack to every wallet that remembers it. At start the node
logs each listener's fingerprint and the URL to publish:

```sh
kradod --testnet ... --print-rpc-fingerprint
# rpc TLS key (onion, 127.0.0.1:28492): kdn1… (curl --pinnedpubkey sha256//…)
# public RPC URL to publish: https://<56 chars>.onion:28481#kdn1…
```

Publish the full URL (`https://host:port#kdn1…`) through the channel that names your node: a
wallet given it accepts only that key. `kradod --rotate-rpc-key clearnet|onion` (refused while the node runs)
replaces a key; announce the new URL the same way, since wallets that remember the old key
refuse the new one until they get its fingerprint. Handshakes are limited per client (burst 16,
2 per second; a wallet keeps its connection alive) and must finish, together with the first
request's headers, within 10 s of connecting. Operator tools: `curl` built with OpenSSL 3.5+ talks to the node with
`curl -k --pinnedpubkey 'sha256//<base64>' https://host:port/ -d '…'`.

## 3. Wallet CLI (`kd-wallet-cli`)

The wallet reads only permanent block data from a node (it never needs witnesses), checks the
headers' RandomX proof of work itself (`--no-verify-pow` skips that and saves ≈ 256 MiB) and
proves its transactions locally (2→2, measured with the default x86-64 target on a quiet 32-vCPU
x86-64 box with AVX-512, 256 GB, shared, load average 7–10: median 511 ms with 12 threads, peak
RSS 83 MB; 5.7 s on one thread, 86 MB; `docs/benchmarks/q128.md` §10).

Global options: `-w/--wallet <file>` (default `wallet.db` in the network's default data
directory, `~/.krado/<network>/wallet.db`, on Windows `%LOCALAPPDATA%\krado\<network>\wallet.db`;
spec 07 §7.15), `--testnet` / `--devnet` / `--network mainnet|testnet|devnet`
(default mainnet, refused until its launch: spec 07 §7.16), `--node <url|auto>` (default: the local RPC port on a devnet, `auto` on mainnet
and testnet: public nodes from the bootstrap list and `get_public_nodes`, kept in
`<wallet>.nodes.json` or `--nodes-file`, with the tip cross-check of 07 §7.10; notes and warnings
go to stderr; a remote node is `https://host:port#kdn1…`, §3.1), `--proxy socks5://127.0.0.1:9050` (reach the node through Tor; in `auto` mode a
local Tor at 9050 or 9150 is used when no proxy is given), `--password` (prefer
`KD_WALLET_PASSWORD` or the prompt). The seed passphrase comes from
`KD_WALLET_PASSPHRASE`, the seed phrase for `restore` from `KD_WALLET_MNEMONIC` or stdin.

```sh
export KD_WALLET_PASSWORD=...                          # or enter it at the prompt
W="kd-wallet-cli -w alice.db --testnet"
$W create                    # prints the 26-word seed (birthday inside): write it down
$W address                   # primary full address; --sub N, --new, --deposit N, --new-deposit
$W sync
$W balance
$W send <address> <atomic units>            # --tier auto (default) | 0..3; --dry-run, --yes
$W consolidate                              # merge small notes: --max-txs 4 (1..16), --tier
$W transfers
$W prove-payment <txid>                     # payment proof (reveals the channel secret)
$W verify-payment <address> <proof hex>
$W export-viewkey                           # full viewing key kdx…; --incoming for kdv…
$W mining-key                               # mining key kdmt… for krado-p2pool (§6.5)
kd-wallet-cli -w view.db --testnet import-viewkey <kdv…|kdx…> --birthday <month>
KD_WALLET_MNEMONIC="..." kd-wallet-cli -w restored.db --testnet restore
```

- **Send confirmation**. `send` and `consolidate` first print on stderr for every transaction: the payment (address, amount), the change back to the wallet,
  the fee tier and the implied fee; on a terminal they ask before anything is built
  (`--yes` skips the question; without a terminal the command itself is the confirmation). The
  transactions are built only if they have exactly that summary; if the chain or the fee changed
  in between, nothing is sent (run the command again). `--dry-run` prints the summary as JSON
  (`{"summary": {"txs": [{"payments": [{"address", "pd", "amount"}], "change", "tier", "fee"}],
  "amount", "change", "fee", "tier"}}`) and stops; the answer of a send has the summary of what
  was sent.

### 3.1 Node keys (07 §7.11)

A remote node is reached over TLS and authenticated by its ML-DSA-65 key: `--node
https://host:port#kdn1…` pins the key given by the operator; without the fingerprint the first key
seen is remembered in `<wallet>.nodes.json` (`node_keys`) and a note on stderr shows it. A
different key later is refused before anything is sent: exit code 3, both fingerprints on
stderr. If the operator confirms the new key, pass it in the URL. `http://` works only for a node
on this computer.

```sh
$W --node https://203.0.113.7:28481#kdn1… sync
$W node-keys list                            # remembered keys (no password needed)
$W node-keys forget 203.0.113.7:28481        # the next connection is a first use again
```

- 1 coin = 10^12 atomic units. Outputs of a coinbase mature after 60 blocks and are spendable after 70 confirmations (the spend anchor is 9 blocks below the tip, 07 §7.2); other notes after 10.
- **Large payments.** A transaction spends at most 8 notes. `send` pays an amount that needs more
  as several transactions to the same recipient, as many as needed, each with its own fee
  (D131, D182; as Monero's `transfer`); the summary first shows how many and their total fee,
  and they can be linked to each other by their timing. `send <address> all` sends everything
  (as `sweep_all`). `consolidate` merges small notes beforehand (self-payments of up to 8 of the
  smallest notes each; 4 transactions by default, `--max-txs N`, or `--all` for every note, as
  `sweep_all` to yourself; `--below <atomic units>` only notes worth less, as `sweep_below`).
  `transfers` lists each own transaction once (`self_transfer`: every output is this wallet's,
  the amount is the fee).
- **Fee tiers.** `--tier auto` (the default) uses the lowest tier the node's mempool admits now
  (`min_accept_tier`, never below tier 0, D99); tiers 0–3 cost ×1, ×5, ×25, ×1000 of `F_min`.
  An explicit tier below the node's minimum fails before anything is built. Every wallet pays
  the same fee for the same tier and shape (the fee is implied, not a field).
- **Addresses** (spec 02; testnet HRPs end in `t`):

  | kind | mainnet / testnet | length (mainnet) | |
  |---|---|---|---|
  | full | `kdf1…` / `kdft1…` | 2 020 characters | first payment carries an ML-KEM ciphertext |
  | deposit | `kdd1…` / `kddt1…` | 126 | single payer only: it reveals incoming payments to that payer |
  | viewing keys | `kdv1…`, `kdx1…` | 126, 228 | |

  Full and deposit addresses and viewing keys carry an 8-byte SHA3 checksum inside the jumbled
  payload, bound to the HRP (D103, D108): a corrupted or truncated string, or one of another
  type or network, is refused. Use QR codes or copy-paste for full addresses.

## 4. Short addresses (removed)

There are no short addresses and no on-chain address registry (removed before the testnet,
D132): give payers the full address (as a QR code or by copy-paste) or a deposit address.
`kds1…` / `kdst1…` strings are refused like any unknown address type.

## 5. Wallet RPC (`kd-wallet-rpc`)

```sh
kd-wallet-rpc -w alice.db --testnet            # 127.0.0.1:18490
```

The same functions as JSON-RPC (modelled on `monero-wallet-rpc`): `get_balance`,
`get_height`, `refresh`, `get_address`, `create_address`, `create_deposit_address`,
`get_deposit_address`, `preview_transfer {destination, amount, tier?}` and
`preview_consolidate {tier?, max_txs?, all?, below?}` (the summary the send confirmation shows,
nothing built: per transaction the payment, change, fee tier and implied fee, then the totals), `transfer {destination, amount,
tier?}`, `transfer_split {destination, amount, tier?}` (as many transactions as the amount
needs, 8 notes each), `sweep_all {destination, tier?}` (everything), `consolidate {tier?,
max_txs?, all?, below?}` (their answers carry the `summary` of what was sent), `relay_tx`,
`discard_preview {confirmation}`,
`resolve_address`, `get_transfers`, `get_payment_proof`, `check_payment_proof`,
`export_viewkey`, `get_mining_key`. `tier` is `0..3` or `"auto"` (default). Every request needs
`Authorization: Bearer <token>` (random token in `<wallet>.rpc-token`, mode 0600, on Windows an
owner-only ACL) or HTTP Basic
credentials set with `--rpc-login user:pass`; a non-loopback `--rpc-bind` requires
`--rpc-login`. Options otherwise as the CLI (`--node`, `--proxy`, …).

After showing `preview_transfer` or `preview_consolidate`, pass its `confirmation` with the
matching spending arguments. A token is valid only for the latest preview and is consumed
before building; if its breakdown changes after sync, request and show a new preview. Use
`preview_transfer` with `amount: 0` for `sweep_all`, and `transfer_split` for a multi-part
preview. Wallets with a pending preview require the token.
A wallet without a pending preview still accepts one-shot spending calls (D234).

## 6. Mining

All ways mine the proof of work of spec 05 §5.5: **RandomX v2** (upstream RandomX master
`a901d5b`, v2.0.1 plus later fixes) with only the Argon2 salt changed (D39, D133), and as the
value compared with the target the v2 commitment `Blake2b-256(blob ‖ RandomX_v2(seed, blob))`
(as in xmrig's `rx/2`). Rewards go to a payment destination `pd` (hex, 32 bytes) of one of
your subaddresses; use a dedicated one (03 §3.6):

```sh
kd-wallet-cli -w miner.db --testnet miner-pd --sub 1    # {"sub":1,"pd":"<64 hex>"}
```

### 6.1 Built-in miner

```sh
kradod --testnet --mine --miner-pd <pd> --mining-threads 8   # fast mode, +2 GiB
kradod --devnet  --mine --miner-pd <pd> --mining-light       # light mode, 256 MiB
```

The template is rebuilt on every tip change and every 10 s. `--mining-delay-ms N` makes the
miner pause on average `N` ms after each own block (a local testing aid). The devnet has a fixed
minimum difficulty (`POW_LIMIT = MAX_TARGET >> 9`, ≈ 512 hashes per block, 05 §5.1, D118): a
light-mode miner thread finds a block every ≈ 5–15 s, a fast-mode core every ≈ 1–3 s.

### 6.2 Block-template RPC

- `get_block_template {miner_pd, extra_nonce?}` → `{height, header, body, witnesses, target, seed}`:
  `header` is the hashing blob (`serialize(Header)`, hex) with the 8-byte little-endian nonce as
  its **last 8 bytes**; `target` is the full 256-bit target (`0x…`), `seed` the RandomX key
  (block id of the seed height). `extra_nonce` (≤ 64 bytes, hex) goes into the coinbase and
  changes `tx_root`.
- A solution is a header whose proof-of-work value `Blake2b-256(header ‖ RandomX_v2(seed,
  header))` (the RandomX v2 commitment, `kd_pow::Vm::pow`), read as a 256-bit little-endian
  integer, is `≤ target`. Submit it with `submit_block {header, body, witnesses}` (body and witnesses
  unchanged) → `{"outcome": "new-tip" | "side-branch"}`.
- Poll `get_info` to notice tip changes. Request bodies may be as large as `max_rpc_body` in
  `get_info` (the largest block valid now; it follows the short-term median).

### 6.3 Stratum bridge (`kd-stratum`)

A separate process between Stratum miners and `kradod` (solo mining: every block pays
`--miner-pd`; the miner's login is ignored). It re-verifies every share with light-mode RandomX v2
(256 MiB), submits shares that meet the network target as blocks and pushes a new job on every
tip change and every `--refresh` seconds.

```sh
kd-stratum --daemon-rpc http://127.0.0.1:28481 --miner-pd <pd> --bind 127.0.0.1:18484
```

Options (defaults): `--start-diff` (10000), `--min-diff` (1), `--max-diff`, `--share-time`
(30 s), `--retarget` (90 s), `--max-connections` (256), `--max-connections-per-ip` (32),
`--max-submits-per-sec` (10, bursts of 20), `--refresh` (30 s), `--poll-ms` (500),
`--verify-threads`, `--password` (or `KD_STRATUM_PASSWORD`; required as the miner's `pass`).
`--daemon-rpc` defaults to the mainnet port 18481: give the testnet/devnet URL explicitly.
A non-loopback `--bind` (a LAN of rigs) lets anyone who reaches it mine for you and spend CPU on
share verification: set `--password` and firewall it. Limits count an IPv6 /64 as one address;
miners are disconnected after malformed or oversized lines, no `login` within 30 s, 15 min idle,
or 32 net invalid requests; an address whose shares keep failing verification is throttled
(250 ms doubling to 30 s).

**Protocol** — the Monero/xmrig dialect: newline-delimited JSON-RPC 2.0 over TCP.

```text
→ {"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"x","pass":"x","agent":"…","algo":["rx/xkd"]}}
← {"id":1,"jsonrpc":"2.0","error":null,"result":{"id":"<session>","status":"OK",
     "extensions":["algo","keepalive"],
     "job":{"blob":"<hex>","job_id":"1a","target":"<8 bytes LE hex>","height":1234,
            "seed_hash":"<32 bytes hex>","algo":"rx/xkd"}}}
← {"jsonrpc":"2.0","method":"job","params":{<job>}}                       (new tip, refresh, vardiff)
→ {"id":2,"jsonrpc":"2.0","method":"submit","params":{"id":"<session>","job_id":"1a",
     "nonce":"<8 hex = 4 bytes>","result":"<64 hex = 32 bytes>","commitment":"<64 hex = 32 bytes>"}}
← {"id":2,"jsonrpc":"2.0","error":null,"result":{"status":"OK"}}
→ {"id":3,"jsonrpc":"2.0","method":"keepalived","params":{"id":"<session>"}}   → {"status":"KEEPALIVED"}
```

`getjob {id}` returns a fresh job; a login whose `algo` list lacks `rx/xkd` is refused. Share
errors (`error.message`, code −1): `Unauthenticated`, `Invalid job id`, `Block expired` (stale),
`Invalid nonce`, `Invalid result`, `Invalid commitment`, `Duplicate share`, `Bad hash`,
`Low difficulty share`, `Too many submits`. As in xmrig's `rx/2`, `result` is the
proof-of-work value (the commitment) and the optional `commitment` the RandomX v2 hash it was
computed from; the bridge recomputes both (`Bad hash` if either differs).

**Nonce layout.** The blob is the header; its last 8 bytes are the nonce. The miner writes its
32-bit nonce into `blob[len−8 .. len−4]` and must leave `blob[len−4 .. len]` alone: the bridge
puts a fresh 32-bit extra-nonce there for every job. The blob length is not fixed (varint
fields): 259–331 bytes (four 48-byte ids, D340/D344, and the 52-byte `state_root`, D372). **Targets:** the xmrig 64-bit form (8 bytes LE);
a share is valid iff the top 64 bits of the proof-of-work value (bytes 24..32 as LE u64) are
below it. The
share target is never harder than the network target, so every block is submitted as a share.

### 6.4 xmrig

`contrib/xmrig/` holds two patches for stock **xmrig v6.26.0** (GPL-3.0-or-later like xmrig;
details, build and `config.json` in [`contrib/xmrig/README.md`](../contrib/xmrig/README.md)):

- `0001-rx-xkd.patch` — algorithm `rx/xkd` (xmrig's RandomX v2 `rx/2` configuration, including
  the commitment, with only `ArgonSalt = "kradoRX\x01"`), the nonce at `blob_size − 8`, and a
  self-test against `crates/kd-pow/tests/vectors.json` before mining starts (`rx/xkd self-test
  passed`). **Fast mode only** (≈ 2.3 GiB): xmrig's light mode does not implement RandomX v2;
- `0002-no-donate.patch` — default and minimum donation level 0 % (xmrig never switches to its
  authors' pool; banner `DONATE 0%`).

```sh
git clone --branch v6.26.0 https://github.com/xmrig/xmrig && cd xmrig
git apply /path/to/krado/contrib/xmrig/0001-rx-xkd.patch
git apply /path/to/krado/contrib/xmrig/0002-no-donate.patch
mkdir build && cd build && cmake .. -DCMAKE_BUILD_TYPE=Release -DWITH_OPENCL=OFF -DWITH_CUDA=OFF && make -j"$(nproc)"
./xmrig -c config.json          # pool "127.0.0.1:18484", "algo": "rx/xkd", "nicehash": false
```

CPU backend only. Tested end to end against `kd-stratum` on a devnet
(`docs/benchmarks/mining.md`). On a devnet about one hash in 512 is a block (`POW_LIMIT`,
D118; before it every hash was a block candidate and the bridge refused most with `Too many
submits`): an 8-thread xmrig finds about three blocks per second; measure hash
rates with `xmrig --bench`.

### 6.5 P2Pool (`krado-p2pool`)

Decentralised pool mining (spec 06 §6.12, 07 §7.12; D164–D171): `krado-p2pool` runs next to
your own `kradod`, keeps the share chain (30 s shares, PPLNS window of 2 main difficulties),
builds templates whose coinbase pays the window, serves Stratum to xmrig (`rx/xkd`) and talks
to other pool nodes over a **Tor-only** overlay (TLS 1.3 `X25519MLKEM768`, ALPN
`krado-pool/1`). Nobody holds funds: a share that meets the main target is a block that pays
every miner of the window.

```sh
cargo build --release -p kd-p2pool --bin krado-p2pool     # also in the release tarballs and zip
# Payout destinations: the wallet's mining key (kdm…/kdmt…), a fresh destination per window.
kd-wallet-cli -w wallet.db --testnet mining-key   # or wallet-rpc get_mining_key
./target/release/krado-p2pool --testnet --node-rpc http://127.0.0.1:28481 \
    --mining-key kdmt1… --data-dir ~/.krado/p2pool \
    --proxy 127.0.0.1:9050 --peer <name>.onion:18485
# xmrig: "url": "<host>:3333", "algo": "rx/xkd"; status: JSON-RPC get_status on 127.0.0.1:3334
```

- Mainnet and testnet peers are onion services only; `--proxy` is required (D170). To accept
  peers, publish a separate onion service for the pool (not `kradod`'s): `--onion-bind
  127.0.0.1:<port> --onion-circuit-id --onion-address <name>.onion:<port>` with
  `HiddenServiceExportCircuitID haproxy` as in §2.3 (`--onion-address` without
  `--onion-circuit-id` is refused, as by `kradod`). Outbound connections each use their own
  Tor circuit and one is replaced every 30 minutes.
- `--pd-policy window` (default) takes a fresh mining destination per PPLNS window, `share` one
  per share, `fixed` one destination; `--payout-pd <hex>` pays a fixed `pd` instead of a mining
  key. The next index is saved in `<data-dir>/payout-index` before it is used.
- Devnets allow clearnet peers (`--listen 127.0.0.1:<port> --peer <ip>:<port>`) and use a
  minimum share difficulty of 16.
- **Status API**: JSON-RPC `get_status` on `--status-bind` (loopback only, default
  `127.0.0.1:3334`), e.g. `curl -s -d '{"jsonrpc":"2.0","id":1,"method":"get_status"}'
  http://127.0.0.1:3334`. Besides the share chain (`side_height`, `shares`, `synced`, `tip`,
  `difficulty`) and counters since the start (`own_shares`, `blocks_found`, `blocks_accepted`,
  `received`, `orphans`), it reports `network`, `version`, `peers` (ready overlay peers),
  `main_height` (the node's tip), `window` (the PPLNS window of a share on the tip: `shares`,
  `entries` with uncles, `own_entries`, `weight`, `own_weight`, `span_secs`; own = this node's
  payout destinations), `miner_total` and `expected_payout` (atomic units: the node's part of the
  window times the miner total of the current template), `pool_hashrate` (window weight over its
  time span), `hashrate` (the node's Stratum miners over the last 10 minutes), `stratum`
  (`connections`, `accepted`, `rejected`), `pool_blocks` and `last_block` (`height`,
  `timestamp`, `own`: pool blocks seen since the start).
- `--stop-on-stdin-close` (also of `kradod`) stops the program cleanly when its standard input
  ends. The pool child managed by krado-lite instead uses `--stratum-stdio`: private stdin and
  stdout carry its integrated miner's Stratum session, with readiness sent only after binding
  completes. Ordinary Stratum listeners remain available as configured (D329).
- **Stratum listens on all interfaces** by default, as P2Pool (`[::]:3333` IPv6-only and
  `0.0.0.0:3333`; a host without IPv6 uses the IPv4 listener alone; D184): rigs on the LAN
  connect directly. `--stratum-bind 127.0.0.1:3333` (repeatable) keeps it on loopback (krado-lite
  does so), `--stratum-password` restricts who may mine. Firewall the port if the host is
  reachable from the internet.
- The xmrig login (`"user"`) is only a label, as in P2Pool: every miner of a pool node mines
  for that node's payout (`--mining-key` / `--payout-pd`). Run your own pool node next to your
  own `kradod` to be paid to your own wallet.
- `--check-live-shares` (off by default, as P2Pool) checks the body of every received live
  share with `kradod`'s `validate_block_template`, fetching missing transactions from the peer
  (`GetShareTxs`; they are used for the check only, never relayed). The result is logged and
  counted in the status API (`bodies_valid`, `bodies_invalid`); shares are accepted either way.
- Pool seeds: each release carries a list of onion pool seeds per network
  (`kd_p2pool::seeds`), tried when the node knows no peer; `--peer` adds your own, `--closed`
  uses configured peers only. The lists are empty until the launch operators publish theirs.
- **Network zones** (D196, as `kradod`'s and the aggregator overlay's): a pool node that is on
  clearnet and on Tor at once (only possible on a devnet) keeps two separate identities. Each
  listener has its own TLS key; the onion address is given out only to onion peers and the
  clearnet address only to direct clearnet peers; addresses learned over Tor are served only
  over Tor and those learned over clearnet only over clearnet (onion addresses received over
  clearnet and IP addresses received over Tor are ignored); seeds go into the address book of
  their zone; bans, the 8 outbound connections, the seed reload and the 30-minute rotation are
  per zone. Shares found by your own miners go first to your **home zone** only (Tor whenever
  `--proxy` or `--onion-bind` is given, else clearnet): your clearnet peers do not see them (not
  pushed, not announced, `NotFound` when asked for; the clearnet tip is the best share without
  them) until another pool node builds a share on one, or a clearnet peer sends one back. Your
  record of them is kept in `<data-dir>/own-shares`. With no onion peer connected your shares
  wait until one connects (then it syncs them): the node warns, and `get_status` reports
  `own_shares_unpropagated` and `own_shares_waiting`. `--proxy` with IP peers only makes Tor the
  home zone while those peers (reached through Tor exits) are clearnet peers, so give at least
  one onion peer. Shares of others are relayed in both zones. On mainnet and testnet every pool
  connection is an onion service, so only the Tor zone exists.

## 7. Epoch aggregation (`krado-aggregator`)

Every epoch (720 blocks ≈ 1 day; 20 on devnet) is meant to be proven by one epoch proof that
aggregates its transaction proofs and the state transition (spec 04 §4.5, 05 §5.10); whoever
gets the first valid proof included is paid the epoch's aggregator reward through positional
payees (D76, D83), and nodes then prune the epoch's witnesses.

```sh
krado-aggregator --testnet --rpc http://127.0.0.1:28481 \
    --payout-wallet-rpc http://127.0.0.1:18490 --payout-wallet-token-file payouts.db.rpc-token \
    --jobs 1 --work-dir ./aggregator-work
```

- It follows its node natively (`get_blocks`, `get_witnesses`; reorganisations rewind to a
  boundary checkpoint), proves the epoch's tree node by node once `last(E)` is `--prove-depth`
  deep (default 10), up to `--window` (4) epochs at once, and submits `C_E` with
  `submit_epoch_proof` in epoch order; the next miner includes it (D120–D124). The work
  directory is resumable. The network is the mainnet unless `--testnet` / `--devnet` (refused
  until the mainnet launches); `--rpc` defaults to the network's local node RPC (18481, testnet
  28481, devnet 38481).
- Payouts: `--payout-wallet-rpc <url>` takes a fresh subaddress per epoch from your
  `kd-wallet-rpc` (07 §7.8), authenticated with its bearer token (`--payout-wallet-token-file
  <wallet>.rpc-token`) or, for a wallet RPC with `--rpc-login`, credentials in the URL
  (`http://user:pass@127.0.0.1:18490`); `--payout <pd hex | full address>` reuses one
  destination (linkable, warned).
- Resources: `--jobs` node proofs at once, `--threads-per-job`, `--inner-cache` (prepared inner
  relations). Roles: a leaf prover (`L2`, 42 s per proof, process peak 29–30 GB), an inner or
  chain prover (`I_k`, `B`, `C`, ≈ 166 s, 56–57 GB; measured with the default build on a quiet
  shared 32-vCPU box), key generation once per build (1 h 20 min, 47.9 GB). One full epoch at 28
  transactions per block takes ≈ 584 box-hours, 25 such boxes for 24 h (computed). Built with
  `-C target-cpu=native` (`scripts/release.sh --flavour native`) on the machine itself, the same
  box proved 5.5–6.2× faster: leaf 7.7 s, inner or chain 27 s, ≈ 98 box-hours, 5 boxes (computed).
  RAM per role, prove times and the number of machines are in `docs/benchmarks/epoch-q128.md`
  §7.3–§7.8.
- **Aggregator overlay** (06 §6.10, D98; design `docs/design/aggregator-overlay.md`): a
  non-consensus P2P overlay of aggregators (ALPN `krado-agg/1`) that splits an epoch into up
  to 64 canonical tasks: `--overlay open|coordinator|helper`, `--overlay-listen <addr>` (never the
  node's P2P address), `--overlay-peer <addr>` (repeatable), `--overlay-closed` (fixed peers, a
  coordinator assigns tasks to helpers, `--follow-assignments-from <coordinator>`; the
  recommended pool setup), `--overlay-proxy <tor socks>` (recommended: the overlay links IP
  addresses to payout `pd`s). Every participant is paid its own payee positions in the claiming
  block.
- **Overlay over Tor** (06 §6.10.1, D138): `--overlay-onion-peer <name>.onion:<port>`
  (repeatable; needs `--overlay-proxy`), `--overlay-onion-bind 127.0.0.1:<port>` for the
  connections of the aggregator's own onion service, `--overlay-onion-circuit-id` when that
  service exports Tor's circuit ids (per-circuit limits and bans, D137, as for kradod §2.3), and
  `--overlay-onion-address <name>.onion:<port>`, which the aggregator advertises to overlay
  peers over Tor connections only (never over clearnet, where it advertises only its clearnet
  `--overlay-listen` address) and which requires `--overlay-onion-circuit-id` (the aggregator
  refuses to start otherwise, as kradod's `--onion-address`). Addresses learned over Tor are
  served only over Tor and those learned over clearnet only over clearnet (network zones,
  D185); `--overlay-seed-node` replaces the release list of overlay seeds. With
  `--overlay-proxy` or `--overlay-onion-bind` the aggregator sends its own claims,
  announcements and proofs to onion peers only (as monerod's `--tx-proxy`) and relays other
  participants' work in both zones, so give it onion peers (`--overlay-onion-peer` or the
  onion seeds). `--follow-assignments-from` also takes an onion address. Onion
  addresses learned in the overlay are dialled through `--overlay-proxy`. Use an onion service
  of its own (not the node's), so that the overlay endpoint, which is linked to payout `pd`s,
  is not linked to the node:

  ```
  HiddenServiceDir /var/lib/tor/krado-aggregator/
  HiddenServicePort 28482 127.0.0.1:28483
  HiddenServiceExportCircuitID haproxy
  HiddenServiceMaxStreams 16
  HiddenServiceMaxStreamsCloseCircuit 1
  HiddenServicePoWDefensesEnabled 1
  ```

  ```sh
  krado-aggregator --testnet --overlay open --overlay-proxy 127.0.0.1:9050 \
      --overlay-onion-bind 127.0.0.1:28483 --overlay-onion-circuit-id \
      --overlay-onion-address <name>.onion:28482 \
      --overlay-onion-peer <other aggregator>.onion:28482 ...
  ```
- On a devnet with mock proofs (`kradod --devnet --insecure-mock-proofs`,
  `krado-aggregator --devnet --insecure-mock-proofs`) claims, payouts, pruning and
  snapshot sync can be exercised without the prover cost.

## 8. Desktop wallet

krado's graphical wallet is the light wallet `krado-lite` (§8.1). The earlier Qt desktop wallet
(a Feather fork) and the wallet library's C ABI were removed (spec D175).

### 8.1 Light wallet (`krado-lite`)

A desktop light wallet in Rust (egui) on the wallet library
([`docs/gui-lite/README.md`](gui-lite/README.md)). It talks to a node over RPC, keeps its keys
locally and checks headers and block roots itself; Tor (daemon, Tor Browser or any SOCKS5 proxy)
is a first-class setting, with remote DNS, `.onion` nodes and no fallback to a direct
connection. No development packages are needed to build it.

```sh
cd /path/to/krado-lite
cargo build --locked --release
target/release/krado-lite --devnet --genesis-time <GT> --initial-difficulty <N> \
    --node http://127.0.0.1:38481             # or --node 'https://….onion:38481#kdn1…' --tor
```

Node settings: **automatic (public nodes)**, the default on mainnet and testnet, or **my own
node** (a URL and an optional proxy; the default on a devnet). In automatic mode the wallet
starts from the release's bootstrap list (empty until a network launches: it then says that no
public node is known yet), learns more nodes with `get_public_nodes`, keeps them in its settings
file, picks one at random with fallback, and compares the tip of three nodes before it syncs; the
status bar shows the node in use and e.g. "3 nodes agree", and a warning when nodes disagree
(spec 07 §7.10). Onion nodes go through Tor only; without a chosen proxy it looks for Tor at
127.0.0.1:9050, then 9150.

Options: `--devnet` / `--testnet` (default: the mainnet once it has launched, as Monero GUI;
until then the testnet, and choosing the mainnet on the start screen shows that it has not
launched; spec 07 §7.16), `--genesis-time`, `--genesis-btc-hash`,
`--initial-difficulty` (devnet only), `--node <url|auto>`, `--tor`, `--proxy socks5h://host:port`,
`--wallet <file>`, `--no-verify-pow`. It opens the same wallet files as the CLI and the RPC wallet
(default directory `~/krado/wallets`; on Windows `%USERPROFILE%\krado\wallets`,
§1.3). A node that serves its RPC as an onion
service needs `kradod --rpc-onion-bind 127.0.0.1:<port> --rpc-allow-host <name>.onion` (§2.3: the
RPC refuses other `Host` names, and applies its per-client limits per Tor circuit). A remote node
is `https://host:port#kdn1…` (§2.6): the status bar shows the key state ("key verified (from
URL)", "key known since …", "new key (first use) — kdn1…", "advertised key"); a changed key of
the node in use opens a blocking dialog (disconnect, use public nodes, or trust the new key after
the operator confirmed it); remembered keys live in the settings file next to the node list
(07 §7.11).

**Mining from krado-lite** (tab *mining*, [`docs/gui-lite/README.md`](gui-lite/README.md)):
the tab shows the wallet's mining key (copy, QR) and mines in the krado-lite process (RandomX
fast mode if 3 GiB are free, else light mode; threads default to half the logical cores, at a
lowered priority; pause and resume; hash rate and shares). Two modes:

- **P2Pool mode** (default): one **mine** button starts the bundled `kradod` with `--tor-only`
  (§2.3; data in the default data directory `~/.krado/<network>/`, on Windows
  `%LOCALAPPDATA%\krado\<network>\`, as a node started by hand; earlier releases used
  `node-<network>/` next to the wallet file, which is not moved; a node that already answers at the
  configured RPC address, e.g. your own, is used instead if its genesis block is this network's),
  shows its sync progress, and once `get_info` reports it `synchronized` (as the Monero GUI)
  always starts its own `krado-p2pool` with the wallet's mining key (refused while another
  program uses its Stratum or status address), then the miner on it. The
  node and the pool node connect only through the Tor proxy (the wallet's, or the one in the
  mining settings): without one, P2Pool mode does not start. When building manually,
  place kradod and krado-p2pool built from the exact pinned core commit next to krado-lite
  (with .exe on Windows). A future verified split wallet binary bundle must do the same;
  the core archive and source-only Lite artifact set do not claim to be that bundle.
- **Stratum mode**: nothing is started; the miner connects to a Stratum endpoint you give
  (`host:port`, a `<name>.onion:<port>` through the wallet's Tor proxy): your own `kd-stratum`
  next to your own node for solo mining (§6.3, `--miner-pd`), or another pool.

1. In krado-lite, turn on Tor under *settings → node* (P2Pool mode: required).
2. Open the wallet; in *mining → settings* choose the mode; for P2Pool add at least one pool
   peer (`<onion>.onion:<port>`, from the pool operators); press **mine**.
3. Once the node is synced the tab offers **use my node for this wallet** (never switched
   without asking).
4. Other miners (xmrig, §6.4) can use the pool node's Stratum address too (port 3333, on all
   interfaces as krado-p2pool's default, as the Monero GUI's P2Pool; `rx/xkd`).

Pool payouts are coinbase outputs to the mining key's destinations: the history shows them as
one row per local day ("pool payouts, <date>: N payments, total X"), expandable to the single
payouts, and the wallet keeps watching at least 10 000 destinations ahead. **stop**, closing
the wallet or quitting krado-lite stops the miner, the pool node and the node, each cleanly;
each logs into its data directory (`kradod.log`, `p2pool-<wallet name>/krado-p2pool.log`).
Antivirus programs may flag `krado-lite.exe` as a coin miner (it contains one).

## 9. Local devnet (`scripts/devnet.sh`)

Three nodes and two wallets on one machine, everything bound to 127.0.0.1, with the real STARK
verifier and real RandomX (light mode). The devnet's minimum difficulty (D118) gives a light-mode
miner thread a block every ≈ 5–15 s; `MINING_DELAY_MS` (default 0) adds a pause after every block
a miner finds.

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins
scripts/devnet.sh start            # node1 mines to wallet A, node2 to wallet B, node3 relays;
                                   # kd-wallet-rpc serves wallet B
scripts/devnet.sh status           # get_info of every node
scripts/devnet.sh cli a balance    # kd-wallet-cli on wallet A (node3)
scripts/devnet.sh cli a send "$(scripts/devnet.sh wrpc get_address | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["address"])')" 1000000000000
scripts/devnet.sh wrpc get_balance # wallet B through kd-wallet-rpc (bearer token)
scripts/devnet.sh rpc 3 get_net_stats
scripts/devnet.sh stop             # SIGTERM every started process, SIGKILL after 30 s
```

Ports: P2P `BASE_PORT+1..3`, node RPC `BASE_PORT+11..13`, wallet RPC `BASE_PORT+20`
(`BASE_PORT` defaults to 38500). Data, logs, pid files and the wallets' seeds
(`*.create.json`, devnet only) live in `DEVNET_DIR` (default `./devnet-data`); the wallet
password is `KD_WALLET_PASSWORD` (default `devnet`); `MINING_THREADS` (default 1). The same
setup, automated and with assertions, is the ignored test
`crates/kd-node/tests/devnet_processes.rs` (`docs/testing.md`).

### 9.1 Private devnet with a real schedule

The devnet preset's genesis (`GENESIS_TIME = 1 700 000 000`, Nov 2023) lies far behind the 120 s
schedule, so its ASERT target sits at the minimum difficulty (`POW_LIMIT`, D118) and every block
is as easy as possible. A private devnet can instead start **now**, so that ASERT behaves as on
mainnet (targets rise when blocks come faster than 120 s and fall when slower; half-life 17 280 s = 4.8 h),
and get a genesis of its own that no other devnet shares (D128):

```sh
GT=$(date +%s)                                  # genesis time: now
GH=$(head -c32 /dev/urandom | xxd -p -c64)      # any 32 bytes: a distinct genesis
kradod --devnet --genesis-time "$GT" --genesis-btc-hash "$GH" \
    --datadir ./priv1 --p2p-bind 127.0.0.1:38480 --mine --miner-pd <pd> --mining-light
# stderr: "kradod: devnet genesis <block id hex>" — the same on every node of this devnet
kradod --devnet --genesis-time "$GT" --genesis-btc-hash "$GH" \
    --datadir ./priv2 --p2p-bind 127.0.0.1:38490 --rpc-bind 127.0.0.1:38491 --peer 127.0.0.1:38480
kd-wallet-cli  --devnet --genesis-time "$GT" --genesis-btc-hash "$GH" -w a.db sync
kd-wallet-rpc  --devnet --genesis-time "$GT" --genesis-btc-hash "$GH" -w b.db
```

- Both flags are accepted **only with `--devnet`**; `testnet` and `mainnet` refuse them
  (the daemon before it opens its data directory, the wallets before they open the wallet file).
- Every node and wallet of the private devnet needs the same two values; a node with other
  values has another genesis and cannot sync their blocks (they do not connect to its genesis), a wallet
  with other values refuses the node's block 0. Keep one data directory per genesis (the node
  database stores its genesis and refuses another).
- `--genesis-btc-hash` takes 64 hex digits in the order block explorers print Bitcoin block
  hashes; the bytes go into the genesis coinbase as given.
- **Initial difficulty (D129):** with `--genesis-time` alone the first blocks are as easy as
  the devnet minimum (≈ 512 hashes) and ASERT needs ≈ 4.8 h per halving of the target to catch up,
  i.e. a burst of hundreds of blocks. `--initial-difficulty N` (expected hashes per block,
  `N ≥ 512`) sets the ASERT anchor to `MAX_TARGET / N` instead, so that the devnet behaves like the
  testnet from the first block: choose `N ≈ hash rate × 120 s` (e.g. ≈ 190 H/s per fast-mode
  core). Every node and wallet needs the same `N` (it is not part of the genesis id; another value
  rejects the chain's blocks).
- krado-lite takes `--devnet --genesis-time <GT> --initial-difficulty <N>` (and
  `--genesis-btc-hash` if the devnet was started with one).
- The aggregator and `kd-stratum` take the genesis from their node and need no flags.
- Use `--exclusive-peer` so that a private devnet never contacts the release's devnet seed
  list (empty today; `--no-seeds` was removed, D178).
