# krado (XKD)

A private, fully post-quantum, proof-of-work cryptocurrency.

- Every coin is a shielded note from genesis; the anonymity set is the whole pool.
- Security rests only on hashes (Poseidon, SHA3/SHAKE), hash-based STARKs with proven soundness (≥ 128 bits), and ML-KEM (X-Wing). No elliptic curves protect funds or privacy.
- Transaction proofs (≈ 275 KB for 2→2, ≈ 305 KB for 8→2, mean sizes measured after D191, `docs/benchmarks/circuit-params.md` §4) are prunable witness: 179 bytes of permanent data per plain 2→2 transaction.
- Succinct state (D65): each epoch proof proves the epoch's state transition and, recursively, the previous one; new nodes verify the latest proof and download a state snapshot instead of replaying history.
- Addresses (full, deposit, viewing keys) carry a checksum inside the jumbled encoding.
- RandomX proof of work (project configuration), ASERT difficulty, 2-minute blocks, Monero-style emission with tail emission.

## Status

**Source preview only.** This checkout does not announce a signed release, a public network,
release-key or maintainer rosters, or a confirmed private vulnerability-reporting channel.
It is under development and has not passed an external security audit. Do not use it with
real value; the public testnet genesis has not been selected here.

| | |
|---|---|
| working on `main` | node over PQ TLS 1.3 (`X25519MLKEM768`), Tor, Dandelion++; node RPC over the same PQ TLS profile with node-key fingerprints and pinning (D158–D163); real STARK proving and verification; wallet CLI, wallet RPC, egui light wallet `krado-lite`; authorized accounts (owner type 1, D151, D157) with a software signer in the CLI and wallet RPC; fee tiers with automatic tier; split sending and consolidation; snapshot sync, `HISTORY` replay, `--state-only`; built-in miner, block-template RPC, Stratum bridge, patched xmrig; P2Pool `krado-p2pool` (D164–D171, D184); conformance vectors checked by independent Python references; fuzz targets for the untrusted-input decoders (`fuzz/`, `docs/testing.md`) |
| also working | real epoch proofs (D65 state-transition and chain proofs, 29 pinned relations), `krado-aggregator` with positional payouts and the aggregator overlay, witness pruning; v1 end to end with real proofs (`docs/benchmarks/v1-e2e.md`); reproducible release tarballs (`scripts/release.sh`) |
| pending | public testnet launch (D15: genesis time, Bitcoin block, `T_A`, seed nodes): `docs/testnet-launch.md`; current limitations: `docs/state-of-project.md` |
| measured | `docs/benchmarks.md` (proofs, epoch aggregation, node bandwidth, chain growth) |

Implementation status and unresolved limits: `docs/state-of-project.md`.

## Repository

| Path | Contents |
|---|---|
| `spec/` | protocol specification (start at `spec/README.md`, decision log) |
| `docs/` | architecture, progress, benchmarks, reviews, testing, dependencies, designs, pending decisions |
| `crates/kd-crypto` | primitives: encodings, KDF, SHA3 Merkle, seed, addresses (bech32m + F4Jumble + checksum), X-Wing, Poseidon1 (D191) |
| `crates/kd-core` | protocol types, canonical encodings, ids, statements, note tree, payee positions |
| `crates/kd-circuit` | transaction circuit (STARK, Plonky3) |
| `crates/kd-epoch` | epoch aggregation circuit (recursive proofs, vendored Plonky3-recursion), pinned verifier keys |
| `crates/kd-consensus` | consensus rules: ASERT, emission, weight/fees, state (note and nullifier trees, coinbase queue), validation, packing |
| `crates/kd-pow` | RandomX (vendored, project configuration), JIT self-test (`kradod --rx-selftest`) |
| `crates/kd-storage` | node database (`redb`) |
| `crates/kd-p2p` | PQ-only TLS transport, framing, handshake, messages, Dandelion++ |
| `crates/kd-node` | node core, mempool, sync (headers, chain proof, snapshot, history), miner, JSON-RPC; daemon `kradod` |
| `crates/kd-wallet` | wallet library |
| `crates/kd-wallet-cli`, `crates/kd-wallet-rpc` | `kd-wallet-cli`, `kd-wallet-rpc` |
| `crates/kd-aggregator` | epoch proof aggregator `krado-aggregator` |
| `crates/kd-agg-net` | aggregator overlay (non-consensus, spec 06 §6.10) |
| `crates/kd-stratum` | Stratum bridge `kd-stratum` for external RandomX miners (xmrig dialect, `rx/xkd`) |
| `crates/kd-p2pool` | P2Pool `krado-p2pool` (non-consensus, spec 06 §6.12): share chain, PPLNS window, Tor-only overlay, Stratum job source |
| `crates/kd-split` | P2Pool payout split shared by `kradod`'s templates and `krado-p2pool` (06 §6.12.5) |
| `crates/kd-tls` | post-quantum TLS profile of the P2P transport and the node RPC, node key fingerprints and pinning |
| `crates/kd-alloc` | global allocator of the programs: mimalloc on the static musl builds, the system allocator elsewhere |
| `crates/kd-buildinfo` | build-script helper of the programs: `--version` with the git commit, the Windows icon |
| `contrib/xmrig/` | patches for stock xmrig v6.26.0: `rx/xkd`, no donation (GPL-3.0-or-later) |
| `krado-lite` (separate repository) | desktop light wallet (Rust, egui; talks to a node over RPC, Tor support; `docs/gui-lite/README.md`) |
| `refimpl/` | independent Python reference implementations and checkers |
| `fuzz/` | coverage-guided fuzz targets (`scripts/fuzz.sh`) |
| `vendor/` | vendored and patched Plonky3 / Plonky3-recursion, patch series |
| `scripts/` | quality gates (`check.sh`, `check-fast.sh`), local devnet (`devnet.sh`), fuzzing |
| `prototypes/` | framework benchmark prototypes (not part of the workspace) |

## Build and test

Requires Rust ≥ 1.88 (stable; the project pins 1.96.1), cmake and a C++ compiler (RandomX).

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-stratum \
    -p kd-aggregator -p kd-p2pool --bins
./scripts/check.sh                 # fmt, clippy -D warnings, tests, Python reference checks
```

- The programs default to the mainnet, as Monero's; until it launches they refuse it: run them
  with `--testnet` or `--devnet` (D189). `--version` prints the version and the git commit.
- Release archives (Linux x86-64 `generic` and `x86-64-v3`, Linux ARM64, Windows x86-64; macOS
  not yet): `scripts/release.sh`, [`docs/testnet.md`](docs/testnet.md) §1.1–1.4.
- Running a node, wallet, miner, aggregator and the light wallet; local devnet: [`docs/testnet.md`](docs/testnet.md).
- Light wallet `krado-lite` (build its separate repository with `cargo build --release`): [`docs/gui-lite/README.md`](docs/gui-lite/README.md).
- Heavy tests and how to run them: [`docs/testing.md`](docs/testing.md).
- Measurements: [`docs/benchmarks.md`](docs/benchmarks.md).
- Architecture: [`docs/architecture.md`](docs/architecture.md); dependencies: [`docs/dependencies.md`](docs/dependencies.md).

## License

BSD-3-Clause (`LICENSE`, as Monero; D187). Third-party code keeps its own licence: RandomX
(`crates/kd-pow/randomx/`) BSD-3-Clause; the vendored Plonky3 crates and Plonky3-recursion
(`vendor/`) MIT OR Apache-2.0; the `contrib/xmrig/` patches GPL-3.0-or-later (not part of any
krado program). Dependencies and their licences: [`docs/dependencies.md`](docs/dependencies.md).
