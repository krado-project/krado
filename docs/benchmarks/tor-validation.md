# Real Tor devnet validation

The real Tor [overlay substage](tor-356-overlay-20261124.md) and the separate
[one-hour pool follow-up](tor-356-pool-20261126.md) have completed. The first pool run passed
its smoke checks without an agreed share tip. The subsequent [matched hour-long
pair](pp5-transport-comparison-20261126.md) converged in both arms. A separate
[staggered-worker run](pp5-staggered-start-20261127.md) reproduced non-convergence on both
links. After the paced-share fix, the [same scenario](pp5-paced-share-fetch-20261127.md)
converged on loopback and in a full hour over real Tor. The existing SOCKS fixtures in
`kd-node`, `kd-agg-net` and `kd-p2pool` remain deterministic simulated Tor tests.

## Scope

`scripts/tor-devnet.py` runs three independent stages. Each creates a new private devnet,
its own userland Tor process, and fresh v3 onion services. It reads only the public hostname
files of these services and its own Tor control cookie. It does not use the system Tor
service, change firewall/MSR/huge-page settings, or access an operator wallet, release key
or proxy credential. All IP listeners bind to loopback; the onion services are temporary test
fixtures on the real Tor network. Every run directory is new, mode 0700, and retained for
inspection. Generated test key files and wallet state must not be published with raw results.

- `rpc`: two real `kradod` processes connect to each other only through onion services.
  `tor_tls_probe` uses the wallet's existing SOCKS connector, the ML-DSA-65 pinning verifier
  and the production PQ-only TLS profile. It measures fresh direct and onion handshakes;
  checks TLS 1.3, `X25519MLKEM768`, the allowed cipher suite and the expected fingerprint;
  then the stock wallet CLI synchronizes through the onion RPC. Giving it the other
  listener's valid-but-wrong fingerprint must exit with code 3.
- `overlay`: two real full nodes, a coordinator and a helper run over their own onion
  services. The instrumented `tor_overlay_probe` uses the production `Aggregator` and
  `ParamSet::V1`; nothing is mocked. A local coordinator configuration with `max_tasks = 0`
  delegates task positions to the helper while the coordinator still assembles the chain
  step. The run requires ready peers, a remote `AggGetNode` fetch, credited helper work and
  an epoch claimed and verified by both daemons. It records engine counters, including
  fetch timeouts and penalties. One job and one prepared inner-relation cache per participant
  bound the proving footprint; task and chain proving are sequential by dependency here.
- `pool`: two real full nodes and two `krado-p2pool` processes connect through onion services;
  two independent patched xmrig processes mine on loopback Stratum listeners. The runner
  requires XMRig's RandomX v2 `rx/xkd self-test passed` in each worker's native log,
  accepted work at both pools and valid shares received by both. It records status, public share-store append observations,
  full decoded shares and passive Stratum jobs. Wrong-algorithm login and malformed-nonce
  submissions must be rejected. These two negative checks do not replace the broader
  adversarial P2Pool integration suite required by PP8.

There are no protocol, consensus-parameter or production scheduler changes. The additional
binary log lines report actual bound onion/status addresses so the runner can use port zero
without a free-port TOCTOU race. The coordinator's `max_tasks` choice exists only in its
measurement example. The pool chain keeps its standard devnet parameters, including
`T_S = 30 s` and `MIN_SHARE_DIFFICULTY = 16`.

## Prerequisites and build

Run on the approved build machine under its shared heavy-job lock, after other proving jobs
finish. Every checkout needs a target directory of its own. The server preflight observed
Tor 0.4.9.15 with `HiddenServiceExportCircuitID`, control and SOCKS support; no xmrig executable
was found on PATH or within four directory levels of the build workspace. Build the pinned
xmrig v6.26.0 plus both patches in `contrib/xmrig/README.md` if a suitable binary is not already
available. Its fast-mode dataset is about 2.3 GiB per miner. Run the pool stage separately
from active epoch provers.

Build from the worktree containing this harness and the address log additions:

```sh
export CARGO_TARGET_DIR="$PWD/target-tor"
export RUSTFLAGS="-C target-cpu=native -C link-arg=-fuse-ld=mold"
export CARGO_BUILD_JOBS=6 RAYON_NUM_THREADS=16
cargo build --release --locked -p kd-node -p kd-wallet-cli -p kd-aggregator -p kd-p2pool --bins
cargo build --release --locked -p kd-wallet --example tor_tls_probe
cargo build --release --locked -p kd-aggregator --example tor_overlay_probe
cargo build --release --locked -p kd-p2pool --example share_store_report
```

The harness uses Python's standard library only. The measurement examples reuse maintained
project dependencies; there is no new cryptographic implementation or dependency.

```sh
# Set this to a new parent under the build workspace. Do not create rpc/overlay/pool below it.
OUT=/absolute/new-tor-validation-parent
mkdir -m 700 "$OUT"
BIN="$CARGO_TARGET_DIR/release"
EXAMPLES="$BIN/examples"
python3 -I scripts/tor-devnet.py rpc --run-dir "$OUT/rpc" \
  --bin-dir "$BIN" --example-dir "$EXAMPLES" --samples 12
python3 -I scripts/tor-devnet.py overlay --run-dir "$OUT/overlay" \
  --bin-dir "$BIN" --example-dir "$EXAMPLES" --overlay-timeout 1800
python3 -I scripts/tor-devnet.py pool --run-dir "$OUT/pool" \
  --bin-dir "$BIN" --example-dir "$EXAMPLES" --xmrig /absolute/patched/xmrig \
  --pool-seconds 3600 --miner-threads 1
```

For the PP5 comparison run two fresh `pool` stages with the same binaries, mining flags,
sampling settings and duration, first with `--pool-transport loopback`, then with
`--pool-transport onion`. Only the pool-to-pool link changes; the two attached full nodes
use Tor in both arms. Each run has one configured pool dial direction (pool 2 to pool 1).
The direct listener binds loopback at port zero, and the dial target comes from that owned
listener's startup log. Both miners are started before waiting for either KAT. The report
records launch and first-observed KAT times separately; this is not a guarantee of zero
work from either miner before sampling starts. A short pilot checks plumbing, not share
convergence or calibration of the 30-second policy. For a staggered-start follow-up on the
same topology, give both arms the same `--pool-first-worker-lead-shares 75`. Pool 2 is
already connected, but its worker does not start until pool 1 has at least 75 own stored
shares. The pre-second-worker snapshot records both tips and counters; the configured
sampling duration starts after both workers' KATs. If the lead is not observed within
five minutes, the fixture fails rather than quietly running a joint-start control. With
`--pool-sync-trace`, only the fixture's pool processes enable the local `kd_p2pool::sync`
trace so private logs can correlate tip announcements, ancestry requests and share
verification. This does not alter scheduling, validation or the P2P protocol.

Place that build-and-run sequence inside one `flock -o <build-workspace>/heavy.lock` job and
write its outer log in the build workspace. Do not overlap it with the real-proof E2E or
bandwidth runs. The first overlay participant generates or loads the V1 relation cache;
the second receives a copy of that public cache only. Proving/verification keys and public
sample proofs in this cache are not release signing keys.

Tor starts with an owned loopback placeholder target. Once each application binds to port
zero, the runner reads its actual address, rewrites only its private torrc, and sends SIGHUP
to the exact Tor PID it started. The control-port file is accepted only after Tor writes a complete, anchored loopback
address line with a valid port; partial numeric prefixes are retried. The SOCKS/control
listeners are pinned to the assigned loopback ports before reload. The runner verifies the target change via the control
protocol. It stops exact owned child processes on success, error or interrupt; it never
searches for a process by a command-line pattern. Runtime directories are never overwritten
or recursively removed.

This follows Tor's documented [control protocol](https://spec.torproject.org/control-spec/commands.html)
for cookie authentication, listener discovery, configuration inspection and byte counters;
HAProxy circuit headers are described by the [Tor manual](https://manpages.debian.org/unstable/tor/torrc.5.en.html).

## What each counter means

The counters are deliberately separate:

- `tls_client_bytes` / `tls_server_bytes`: bytes passed through the TCP stream after SOCKS
  setup until the fresh TLS handshake finishes. They include TLS record framing and any
  coalesced handshake traffic, but exclude SOCKS negotiation, HTTP requests, TCP/IP headers,
  Tor cells, relay-link TLS and circuit setup. They are not Tor wire overhead.
- `connect_us`: stock wallet TCP/SOCKS CONNECT wall time, before the TLS meter starts.
  `handshake_us`: subsequent TLS wall time. Neither is a server CPU-time measurement.
- `*_tor_process_counters`: separate before/after `traffic/read` and `traffic/written` values
  from the isolated Tor daemon. This daemon handles both client and onion-service ends and
  other fixture streams; its aggregate delta includes control-plane/background activity and
  cannot be attributed to RPC alone or treated as a per-node overhead multiplier.
- `wallet_cli_sync_ns`: end-to-end CLI time, including process startup, wallet opening and
  the real RPC exchange. It is not a pure RPC round-trip figure.
- `stored_observation_delay_ms`: absolute difference between the two pools' first observed
  complete records for the same canonical share id. This includes pool verification,
  scheduling and up to the polling interval of observation error, not only Tor transit.
- First Stratum job lag joins the earliest eligible observed job for each pool and parent to
  a uniquely observed main-chain tip activation. Per-node RPC timestamps bracket that
  change from the previous old-tip request start to the new-tip response end. Job refreshes
  on the same parent are not separate latency samples; initial, skipped and reactivated
  tips do not provide unambiguous windows. Report both all observed jobs and the number of
  activations with a first job. The bounds include polling and observer scheduling, not
  pure transit. `stratum-jobs.json` and `pool-samples.json` retain the raw observations.
- Report share-tip agreement at the last sample and the number of matching samples out of
  pairs with nonempty tips. Ancestry and uncle statistics refer to pool 1's final tip, not
  a network-wide canonical view when the share tips differ.
- `orphans` in the status API is the current pending-orphan queue, not cumulative orphan
  loss. Its maximum is recorded separately. The share-store decoder reconstructs final
  ancestry and included uncles. Fractions use only observed stored shares after startup
  warmup and omit the last nine share heights as right-censored. Shares outside final
  ancestry/uncles are reported as unreferenced stored shares, not as a count of all shares
  ever mined or rejected. The summary includes nominal binomial Wilson intervals as
  a reference only. Share outcomes can be correlated; independence is not established,
  so these are not demonstrated 95% coverage bounds for the observed time series or
  other network conditions. Independent runs and time-block analysis are needed for
  uncertainty estimates that account for that dependence.

`--difficulty` is a private-devnet override, not a proposed launch value. RPC/overlay stages
use the standard 512 minimum; the pool stage defaults to 262144 to avoid an artificial flood
of main blocks by fast-mode xmrig. Record the measured hash rate and actual difficulty
trajectory when interpreting share timing. Changing this test fixture does not change `T_S`.
The summary reports both startup-inclusive and steady-sample share intervals. One hour is
about 120 shares at the target interval before exclusions: too little to establish a small
orphan-rate upper bound. Use longer runs and additional geographical vantage points before
claiming broad validation of the 30-second policy.

## Evidence and closure

Each retained directory contains `report.json`, process logs, exact owned PIDs/argv in
`commands.json`, TLS or overlay JSON samples, and pool raw traces where applicable. An aborted
run records `passed = false`. A smoke pass does not imply share-tip agreement or policy calibration.

- A6 needs the actual overlay run with verified remote proof exchange and a claimed epoch.
- M1 obtains measured handshake bytes/wall times and the Tor RPC path here. Matched binary-size
  deltas and server CPU-time measurements remain separate until measured.
- PP5 needs sufficiently long, real-Tor share/uncle/orphan/job observations with stated sample
  uncertainty. The same-host Tor run is a starting point, not a multi-region result.
- PP8 obtains independent daemon/pool/miner process evidence and two negative Stratum checks;
  broader adversarial pool scenarios remain until exercised.

Lightweight preparation checks (no Tor, mining, proof or network beyond a local mock controller):

```sh
python3 -B -I -m unittest discover -s scripts/tests -p 'test_tor_devnet*.py' -v
cargo-fmt --check
```

The Rust examples and startup log changes still require the root agent's server compilation,
clippy, changed-crate tests and full gate before merge. Do not infer those results from the
Python checks.
