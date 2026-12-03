# Pixel 7: internal manual ARM64 benchmark

This is an internal diagnostic bundle, not an Android wallet/miner release. No phone result
is recorded yet. It uses synthetic public test fixtures and never opens a wallet, connects to
a node, or broadcasts a transaction. The owner runs it manually and returns the result files.

## On the phone

Prerequisites: a real ARM64 Android phone, Termux with Python 3, about 300 MiB of free storage,
and at least 2.5 GiB `MemAvailable` for the transaction tests. The runner checks the actual ABI
and records the Android version; the model name alone does not establish compatibility.
Use a Termux distribution from its [official installation instructions](https://github.com/termux/termux-app#installation).
Do not mix app/plugin signing sources or uninstall an existing Termux installation for this test.
If Python is missing, install it yourself with `pkg install python` in Termux.

Transfer the supplied `phone-bench-<commit>.tar.gz` to the phone using your usual file-transfer
method. Extract it inside Termux's private home directory, **not** on shared `/sdcard` storage.
For example, if Android's file picker has already copied the archive into Termux `$HOME`:

```sh
cd "$HOME"
sha256sum phone-bench-<commit>.tar.gz
# Compare with the digest supplied separately with the archive before extraction.
tar -xzf phone-bench-<commit>.tar.gz
cd phone-bench
python3 -I phone-bench.py --output "$HOME/phone-results-cold"
```

Use the actual archive filename instead of `<commit>`. Extract into a new directory if
`$HOME/phone-bench` already exists. Shared-storage access and transfers are outside this runner;
it does not grant Android permissions, install apps, or change phone settings.

Keep Termux visible while the run is active. Start with the phone idle and cool, record whether
it is charging, the room temperature if known, and any observed throttling or interruption.
Use the same charging and screen conditions for comparisons. Do not change CPU governors,
disable Android protections, enable swap, or root the phone. Stop with Ctrl+C if needed;
partial `results.json` remains available. After the first run and a return to idle temperature,
an optional second run uses a new output directory, for example `phone-results-repeat`.
This is a separate run; it does not mean OS caches were flushed.

The default run takes up to several minutes. `--pow-only` skips proving; `--seconds 5` shortens
the warm PoW rate window. One thread is used throughout. The default never allocates the
RandomX fast-mode dataset (~2 GiB), and epoch aggregation is not included.

Send back the complete result directory (`results.json`, stage `.stdout` and `.stderr` files)
plus your observations. The runner records only model, OS/API/ABI, kernel release, CPU model
fields, memory and readable thermal/battery sensors. It does not collect device serials,
IMEI, MAC addresses, hostnames, account names, full environment variables, or wallet data.
Output paths can appear in execution errors: inspect results before sharing.

## What the measurements mean

1. `jit-selftest` invokes the maintained RandomX v2 self-test in its own process. It must
   explicitly report `RandomX JIT ok` to establish real ARM JIT coverage. A crash, execution
   refusal or interpreter fallback stays in the report; it does not count as a JIT pass.
   `randomx_arm_jit_result` is explicitly `FAILED` unless the JIT probe passes; successful
   interpreter measurements cannot close the ARM JIT check (M2).
2. `vectors` checks all five committed project-salt v2 hashes and commitments against
   `kd-pow/tests/vectors.json`. After a failed JIT probe, these and the rate use the interpreter,
   like the daemon's fallback. The actual VM flags are recorded.
3. `light-rate` measures cache/VM initialisation, the first hash and then a warm rate for
   `Vm::pow` (RandomX hash plus v2 commitment) on 185-byte synthetic header-sized blobs with
   unique nonces. It represents the PoW portion of light header verification and light mining.
   It is **not** full header validation, chain sync, wallet scanning, network throughput or
   fast-mode mining, and cannot close those broader hardware items alone.
4. `tx-2-to-2` and `tx-8-to-2` each run in a fresh process, with the current `ProofParams::V1`,
   maintained `testkit::honest` fixture (seed 1), production proof randomness and canonical
   proof encoding. Each makes two proofs. Iteration 0 is the first prove call in that process;
   iteration 1 reuses prover/verifier analysis caches. Fixture and constructor setup time are
   separate. `prove_us` includes witness conversion, trace generation, checks, proving and
   encoding; `proof_bytes` is the proof payload, excluding transaction/witness framing.
   Each proof verifies, and must fail for a modified transaction id. Verification time is a
   single sample per proof, not a distribution. Two samples cannot establish a tail bound.

`prove_process_peak_rss_kib` is Linux `VmHWM` after proving, a cumulative process high-water
mark including setup. On iteration 1 it also includes iteration 0's verification. The runner
also samples child RSS every 100 ms and kills only its exact owned child PID above 1.5 GiB or
the stage timeout (120 s self-test, 180 s vectors, 120 s plus the rate window, 300 s per shape).
This watchdog is a sampled stop mechanism, not an OS allocation guarantee: Android can kill
the process first, and short peaks can exceed the sample. Unreadable RSS/thermal data remain
absent/null; absence is not a successful memory/thermal measurement. A skipped/failed stage
cannot be reported as meeting the phone time/RAM target. No claim about the phone target or
production mining performance should precede the returned measurements.

## Compatibility

The bundle contains ARMv8-A static PIE musl Linux executables, reusing the maintained ARM64
release toolchain and allocator. It has no glibc or Android shared-library dependency. This
does **not** certify compatibility with every Android kernel, app sandbox or SELinux policy:
the first execution is a compatibility test. Do not install a Linux emulator or use QEMU for
these hardware results. If execution fails, return the error; do not change security policy.

Termux's [execution environment documentation](https://github.com/termux/termux-packages/wiki/Termux-execution-environment)
explains app-private executable paths, Android/Bionic versus other Linux libc environments,
and Android executable-memory constraints. Android's [Android 10 behaviour changes](https://developer.android.com/about/versions/10/behavior-changes-10#execute-permission)
describe writable-app-directory execution restrictions for apps targeting API 29. Termux's
supported execution arrangement matters; copying an ELF to arbitrary Android storage is
insufficient. A refused JIT is evidence about that runtime, not permission to bypass W^X.

## Build and provenance (maintainer)

Run on a dedicated builder after reviewing/committing the source and while the heavy-job
queue is free. Use the pinned Rust 1.96.1 installation and the maintained Bootlin musl 1.2.5
ARM64 cross toolchain. Supply your own absolute, separate paths; no private infrastructure is
required or implied:

```sh
cd /path/to/reviewed-checkout
export CARGO_TARGET_DIR=/path/to/separate-phone-work
export AARCH64_MUSL_CROSS=/path/to/verified-toolchain/bin/aarch64-linux-musl-
flock -o /path/to/builder-heavy.lock \
  bash scripts/phone-bench-build.sh \
  /path/to/new-phone-bench-archive.tar.gz
```

Replace placeholders with the dedicated checkout, verified existing toolchain and source
commit. Run the reviewed build script and `prepare-build-source.py` helper from the trusted
script location. The builder first uses the trusted helper's `--check-worktree` check; it
does not run source-local `git status`, fsmonitor callbacks or checkout filters. The helper
then prepares the input internally before compiler flags, Cargo,
licence generation or build metadata are processed: only the selected commit's blobs are
materialized under a fresh `phone-source.*/input` directory in that work area, with
fresh Git metadata and detached HEAD. The build then uses that prepared input in the same
shell. The caller's `CARGO_TARGET_DIR` names a project-local work area, not the final Cargo
target directory. Its resolved path must be outside the original checkout: a prepared input
nested under that checkout would still inherit its ancestor `.cargo/config` files. Each
invocation creates a new sibling `phone-cargo-target.*` for that exact
prepared input and switches `CARGO_TARGET_DIR` to it. Compiler `TMPDIR` is set to this actual
target's `tmp` child before flags and Cargo are processed. No compiled target is reused across
different prepared source paths. Compiled targets remain available for inspection; the
temporary input and packaging directories are cleaned by the build script's exit trap.
The original checkout's index flags, ignored files, local config, filters and replace refs
are not build inputs. A clean `git status` alone
does not establish that property because index flags can hide modified worktree files.

Do not share this work area across concurrent jobs or unrelated checkouts. `--locked` builds the project-salt
PoW self-test/example and the circuit example with `--no-default-features` (no parallel
proving feature). The script checks each ELF is AArch64 DYN with no interpreter or needed
shared libraries, and includes licences/notices. It never runs a phone benchmark.

`BUILDINFO.json` binds the exact selected commit/tree, lockfile and benchmark/vector source
hashes, compiler versions, target/profile/parameters and bundle file hashes. It records
`source_input_method: committed-blobs-v1` and the SHA-256 of the trusted preparation helper.
This identifies the committed build input; it does not make the compiler/toolchain environment
hermetic or establish independent rebuild agreement. Operator-controlled Cargo configuration
in the work area's ancestors or `CARGO_HOME` remains trusted build environment. The archive uses
sorted entries, fixed commit timestamps, numeric owners and `gzip -n`. Rebuild comparison
requires identical compiler/toolchain/dependency inputs; the script is a reproducible recipe,
not evidence that two independent builders already produced matching binaries. Send the
outer archive SHA-256 through the same trusted private channel as the package; its internal
hash manifest is integrity metadata, not a release signature. No release keys are needed.

Before handing the package over, the maintainer must complete the project quality gates and
cross-build checks. A native/QEMU developer smoke test can check the package mechanics,
but must be labelled separately and never substituted for the Pixel 7 results.

## Prepared bundle (2026-11-23 UTC)

`phone-bench-historical-commit-009.tar.gz` was cross-built from clean committed-only input
`historical-commit-009`, tree
`historical-tree-070`, after successful fast/full root+wallet
and vendored periodic gates. Size: 2,261,852 bytes. Outer SHA-256:

```text
144b1d606b9ab0b8cfb6fdff67e155ecbbecfe8e4d6532bf1ccc326698a2db73
```

All three executables are AArch64 DYN with no interpreter/shared-library dependency.
The coordinator independently checked archive members, exact commit/tree/helper and source
hashes and every internal file hash. BUILDINFO
and checksum retain the build record.
The owner received the private diagnostic bundle and commands. No Android execution, ARM
JIT success, phone proving time or RAM target has been established; manual results remain
pending and hardware gates stay open.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
