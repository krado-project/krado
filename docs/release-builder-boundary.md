# Portable builder and release boundary

The portable builder recipe remains in contrib/release/: Containerfile, apt-pins.sha256,
inputs.lock.json, install-inputs.py and build-entry.sh. The pinned base image and toolchain
inputs are preparation, not evidence of a built/tested final image or independent rebuilds.
Builders choose an already authorized isolated runtime and authenticate the final image digest.
The private server-runtime bootstrap script/lock/operational plan are not public prerequisites.
They are excluded from this source export; no runtime, host path, UID, service or operator is
silently prescribed. That private bootstrap's existence did not establish OCI isolation.
Do not mount a source tree, home directory or keys or host-network project build as a fallback for a failed
isolation check. Review actual mounts, hooks, PID/mount/cgroup namespaces, seccomp and network
boundaries before executing source. Source preparation and the actual environment are separate.

Core and Lite now have separate committed trees and source identities. The core release script
builds the core programs only. Lite must use its own source/tag/commit in its separate artifact
set; it pins the exact public core commit. A source-only Lite release recipe is provided and
uses the same D202 tag/commit/version descriptor and full canonical source archive. Binary
orchestration, bundled daemon/P2Pool provenance, native platform checks and actual reproducible
results remain required; a source-only archive is not a successful binary release.

D202 remains unchanged: each artifact set has one canonical committed source archive and one
RELEASE.json identity, both covered by the dual-signed SHA256SUMS. Do not insert a second
repository into the core source archive or silently add fields to its bounded descriptor.
Any future combined artifact-set extension needs explicit review and the applicable policy.
