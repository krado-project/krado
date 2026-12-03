# Internal validation-wave review (2026-11-23)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Base: `historical-commit-067`. This records internal technical
review and test limitations, not external audit or maintainer approval. Runtime evidence
is recorded separately as it becomes available. No public publication was performed.

## Node and periodic evaluation

Two reviewers independent of the N12 author checked the indexed fork choice, bounded
side-leaf collection, RandomX caches and strict-old-parent scoring. A confirmed race mixed
the manager cached tip with newly collected core headers; the author fixed both awaited
lookups to capture parent/work presence together with the current core tip. The exact
200/201 boundary regression is included. Main-header/index RAM still grows with chain
height; no global memory bound is asserted or accepted on the owner's behalf. Detailed
reasoning and unresolved architecture are in `node-audit-followup-2026-11-23.md`.

The periodic-LDE patch's independent mathematical review and raw modular-arithmetic oracle
were independently cross-checked (896 cases / 148,200 cells). The new Rust oracle compares
the actual public evaluator against inverse DFT and Horner arithmetic. The patch itself,
proof-system parameters, transcripts and pinned keys are unchanged; see
`plonky3-periodic-lde.md`. Actual server Rust gates remain a separate requirement.

## E2E isolation and lagged recovery

Independent read-only review found no confirmed defect in the repaired standard phase 7
or optional lagged-reorg test. Exclusive peers bypass the persisted learned peer book,
anchors, seeds and feelers. A held dummy listener and changed private-node listening port
exclude public inbound/outbound reconnection during isolation; Ready checks guard it.

The optional mode checks that the source lacks the old snapshot but serves the latest one,
ages the common boundary beyond undo+epoch length, expires grace using observed heights
and keeps the rollback itself within the unchanged undo horizon. Mining/proving is frozen
until exact reconstructed height, canonical manifest/chunk roots and the client's exact
older base are observed. A sole-source topology prevents using the winner's retained
snapshot. The winner has only its first source connection when a returned proof is observed
pending, excluding reconnect inventory as a substitute for N14's announcement.

The standard mode alone does not establish N15's missing-boundary regression. The lagged
mode still must run. It also does not force latest-chain-proof absence: prune depth is at
least undo, so D200's additional D115 reacquisition path remains covered by its focused
regressions rather than this claim.

## P2Pool and manual phone package

Independent review checked model window/uncle math, threshold overshoot, sampled payout,
work ordering, alternative-chain timestamp-span rule, actual Payout::current job timing
and the production-API fixture. Self-test passed; fixture regeneration is byte-identical
and all recorded source hashes match. The counterexample credits three destinations; it
is a window/payout mechanics check, not a mined/retarget-validated trace. D203 retains the
production rotation/output rules and corrects the documentation. The month matrix and
Rust API trace require actual server execution.

The phone examples use current V1 proofs with verification and changed-txid rejection,
five real project-salt RandomX v2 vectors, one light cache and no dataset. The builder
uses one-thread/no-default-features transaction proving, the existing static-PIE wrapper
and source/toolchain provenance. The runner kills only its exact owned child, preserves
partial output and marks a refused JIT FAILED even when interpreter measurements work.
Five failure-path Python tests and shell syntax passed. No real phone result exists;
Android compatibility, RAM/time targets and ARM JIT remain open until manual execution.

## Publication and signed release tooling

Publication review confirmed symlink escape in pin-lite, missing obvious private-key
marker detection and missing IPv6 endpoint review. The author corrected them with
synthetic fixtures and external-file sentinels. Final independent re-review reproduced
19 passing fixtures, including IPv6 with terminal prose punctuation and file, repository-root and ancestor
symlink and hardlink refusal before target reads or writes. Both Git read paths disable
lazy fetching and permit file transport only; an independently probed partial clone with
a missing blob failed closed without fetching. The frozen script SHA-256 is
`543d2a6dc90f7230bf7d7d5b1b08831d77cc42505f1ace890e942154056bde80`.
The offline tool requires exclusive ownership during validation; its content audit is a
heuristic, with manual identifier/opaque-file review still required. Same-scanner baseline
findings decreased from 277 to 21; no identities or external launch evidence were invented.
No real secret was read to establish these findings.

Release review confirmed signed-tag alias, incomplete source binding and dependence on
local Git attributes/configuration. A genuine temporary-fixture replay also showed that
a newly classical-signed tag at an old commit could reuse the old PQ-signed artifact set.
D202 binds tag/commit/version in RELEASE.json within the existing dual-signed SHA256SUMS.
Independent review reproduced rejection of that unchanged old set and acceptance of a
fresh descriptor with fresh dual endorsements. Eight independent real-backend descriptor
cases passed; no algorithm, signature context or quorum changed.

Further source review reproduced incorrect clean-source claims via refs/replace,
assume-unchanged/skip-worktree, ignored Cargo configuration and Git callbacks. The trusted
prepare-build-source.py helper now copies only selected committed blobs and exact shallow
Git metadata. It never copies the old index/config/hooks/alternates, private caches or
parent history. Byte/mode/extra-path checks use isolated Git metadata rather than invoking
raw status callbacks. Destinations inside the original checkout, including symlink aliases,
are rejected so Cargo cannot inherit that checkout's ignored ancestor configuration.
Both independent reviewers reproduced all eight source fixtures on final helper SHA-256
`9cd9d183f7d78ea7371be9c159cc5f45ca01c878a49617ad6dc879a4e61c775f`.

The coordinator reproduced all 38 release fixtures locally (49.556 s) and all eight source
fixtures (1.627 s) on the integrated tools. Release test output (private execution transcript omitted; commands and result limitations retained here)
and source result summary (private execution transcript omitted; commands and result limitations retained here).
All generated signing keys were local disposable fixtures, never real release keys.

The phone builder uses that same helper, a source directory outside the original checkout,
a fresh Cargo target per prepared source and a matching temp directory. It records the
source method/helper hash. Prefix mappings put parents before specific paths; actual
Rust/C source and target remappings cannot retain a random preparation-directory suffix.
Global/operator Cargo configuration and compiler inputs remain trusted environment inputs;
source isolation alone is not hermeticity or independent rebuild evidence. Runtime preparation is a separately reviewed scaffold and queued plan. Two reviewers
checked its private modes, cleaned wrapper environments, project-local state and disabled
runtime cgroup management. One independently verified the cached Debian InRelease signature,
Packages checksum and all seven package records against the lock. No package bytes were
downloaded or extracted and no OCI runtime was executed in that review. Actual ELF/CLI,
namespace and read-only cgroup-mask probes remain required before project code runs; see
[the portable builder boundary](../release-builder-boundary.md). No container image, cross-host
comparison, real release signatures or ARM/phone execution is claimed by these tests.

## Final phone metric correction

The coordinator found that no observed process RSS was reported as zero despite the
documented unknown/null contract. It now remains None until a real VmRSS/VmHWM sample;
only known samples participate in the peak/watchdog comparison. The ordinary deadline
and exact-child cleanup are unchanged. A real-child regression with unavailable status
checks the null result. Both non-author reviewers independently reproduced all six runner
tests and approved the delta; no phone execution occurred. Reference release backend
versions are recorded in [dependencies.md](../dependencies.md) and the local backend-version log.
