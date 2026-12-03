# Standalone Core890: completed trusted-host compatibility gate

On 2026-11-24 the TEST-ONLY standalone Core export completed its normal host source
compatibility gate: all 12 planned stages exited zero. The default Rust test log contains
1,141 passed, zero failed and 38 ignored tests across 151 result batches, ending with
`check.sh: all gates passed`. This records source compatibility on the existing trusted
host; it is not an optimized release-binary, OCI, reproducibility or release-authority result.

## Source, environment and method

The input is commit `890ee13601cfba2d2da41e081846870d63aa4958`, tree
`39aaf31e612bab2fd3bde498eabeea2e89e60fd9`, from the private
`standalone-core-test-20261124` branch and `TEST-ONLY-standalone-core-20261124` tag.
These identify a test export, not production release authority. The runner materialized
committed blobs into a fresh disposable `gate-source` and validated the initial source through
the pinned trusted helper before building. Cargo home, registry snapshot, target and tmp
belonged to the new job; the existing host environment and shared sccache were trusted.

The parameter receipt
records Rust/Cargo 1.96.1, clang/mold, sccache, and six Cargo/CMake/Rayon/Rust-test threads.
Locked/offline Cargo metadata completed, using a private registry copy. The 20-member Core
workspace includes its Rust wallet libraries/CLI/RPC, not the separate Lite project.
The explicit Clippy command was
`cargo-clippy clippy --workspace --all-targets --offline --locked -- -D warnings`.
Here all-targets means Cargo target kinds on this host, not all platforms or feature sets.

The stage list and individual
command/start/finish/exit receipts cover prerequisites, registry copy, committed-source
preparation, pinned parameters, locked/offline metadata, resource checks, fmt, Clippy,
full check and final verification. The hash-bound check script also runs the TLS12-absence
check and eleven isolated Python reference/vector/test entrypoints. Their successful output
is suppressed; no separate Python test count is inferred.

## Observed results and limits

| Observation | Recorded result |
|---|---|
| Planned stages / overall exit | 12 of 12 zero / zero |
| Default Rust summaries | 151 `ok` batches; 1,141 passed, zero failed, 38 ignored |
| Overall stage-wall interval | 06:26:22Z–07:40:34Z: 74m12s |
| Full-check stage-wall interval | 06:29:31Z–07:40:34Z: 71m03s |
| Available disk / memory before full check | 113,335,443,456 / 15,775,244,288 bytes |
| Generated disposable-source bytecode paths | 35 `.pyc` files inventoried after tests |

The test totals are parsed from the preserved
full log; result batches include
zero-test and documentation batches. The 38 ignored cases were not exercised by this default
gate. Stage-wall intervals include the recorded shared-host work and are not isolated compiler
benchmarks. Availability snapshots are scheduling checks, not peak RSS or minimum hardware
requirements.

The bytecode inventory
qualifies the final source as disposable. Initial committed-source validation does not mean
the post-test tree was clean. A release job must materialize fresh, separately validated
committed source and its own target; these tested inputs/outputs are not a release capsule.

No optimized binaries were signed or packaged by this gate. OCI/image execution, independent
rebuilds, release-byte reproducibility, cross-platform builds, Lite compatibility, signing,
quorum/physical authority and hardware-specific performance remain outside this result.
The exact recorded scope is
SOURCE_COMPATIBILITY_ONLY.

## Evidence capsule

CAPSULE.json lists the bounded copied
receipts and omissions; SHA256SUMS binds
their exact bytes. All 67 original raw files were size/hash checked locally. The capsule
copies 65, including the full check log, all stage receipts, environment/pins and bytecode
inventory. The large Cargo metadata and Cargo normal-dependency tree listing remain in the private
`standalone-host-core-890-20261124` artifact; their sizes/hashes remain in the unchanged
original inventory, SHA256
`abe0794cbfd27e8d1bdc4f12fd956c72555c4a497ae44bc2a7b8e3eabe25506b`.

The preserved independent interpretation,
SHA256 `f3c2b189fa998a932d820fd118895f505c23895d09e82b80cfe9c5485ca362c3`,
agrees within this compatibility-only scope. Local report preparation reran no build or
server job and changed no raw bytes. This report closes no project item.

Raw run logs and local evidence files referenced in the original measurement notes are not distributed with this public source summary.
