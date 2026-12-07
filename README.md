# krado (XKD)

A private, fully post-quantum, proof-of-work cryptocurrency.

krado targets 128-bit security against quantum computers: every property that protects funds, supply or state is designed to need at least 2^128 quantum work ([Security level](#security-level)).

- Every coin is a shielded note from genesis; the anonymity set is the whole pool.
- Security rests only on hashes (Poseidon1 on KoalaBear, SHA3/SHAKE), hash-based STARKs, and ML-KEM (X-Wing). No elliptic curves protect funds or privacy.
- Transaction proofs use the Q128 proof system (degree-16 challenge field `X^16 − 3`, 13-element in-proof digests, rate 1/16 with 133 queries in the Johnson regime, D384, `docs/design/pq128-jbr.md`). They are about 0.48 MB (2→2) and 0.58 MB (8→2) (measured means of the D392 sample, `docs/benchmarks/q128.md` §9; decoding bound 1 MiB) and are prunable witness: 211 bytes of permanent data per plain 2→2 transaction (spec 03 §3.5).
- Succinct state (D65): each epoch proof proves the epoch's state transition and, recursively, the previous one; new nodes verify the latest proof and download a state snapshot instead of replaying history. Epoch proofs use the same Q128 geometry with the BHT hashes computed in-circuit (D376; node proofs rate 1/8, 162 queries in the Johnson regime, D386); after D390 (D393–D396) a node proof is about 3.6 MB and an inner or chain prover process peaks at 56–57 GB of RAM, a leaf prover at 29–30 GB (measured, `docs/benchmarks/epoch-q128.md` §7.4). Aggregators receive 3 % of the block reward and 50 % of the fees (D367).
- Addresses (full, deposit, viewing keys) carry a checksum inside the jumbled encoding.
- RandomX proof of work (project configuration), ASERT difficulty, 2-minute blocks, Monero-style emission with tail emission.

## Security level

Quantum work per property, from spec 08 §8.2 (also spec 01 §1.1, `docs/benchmarks/q128.md` §8–9, `docs/benchmarks/epoch-q128.md` §6.3–6.4, §7): Grover for preimages and keys, BHT (Brassard–Høyer–Tapp, with quantum RAM) for collisions, QROM work-normalised for proofs (D337–D344, D368–D371, D384, D386).

| Property | Quantum work | Model and parameters |
|---|---|---|
| Hash preimages (`sk` → keys, 9-element digests) | 2^139 | Grover; protocol sponge `H` with rate 11 / capacity 13 |
| Collisions of 13-element digests (`ok`, `pd`, `cm`, tree nodes, `state_root`, `VK_C`), capacity of `H` | ~2^134.3 | BHT; ~2^161 without quantum RAM (CNS); MD2 tree node (D371) |
| Transaction-proof soundness | 128.21 bits (2→2 and 8→2) | QROM, project calculator; rate 1/16, 133 queries, Johnson regime (D384) |
| Epoch-proof soundness (node proofs) | 128.3 bits per proof step | QROM, project calculator; rate 1/8, 162 queries, Johnson regime (D386) |
| Note encryption, first contact | ML-KEM-768 (NIST category 3) | X-Wing; secrecy and recipient anonymity rest on ML-KEM-768 alone (D382); deposit and self channels: SHAKE256, 256-bit keys, 2^128 |
| Seed; chain ids (`txid`, block id, roots) | 2^128; 2^128 BHT (~2^153.6 CNS) | seed: Grover, 26 words, 256 bits (D341); ids: SHA3-384, 48 bytes (D340) |

Below that level or classical by design: collisions of 9-element digests (`nf`, `rho`, `rcm`, ~2^93 BHT) are not targeted, they harm only the note's author (D369); Tor is classical and not post-quantum (spec 08 §8.3); the X25519 halves of X-Wing and of the TLS key exchange `X25519MLKEM768` add no quantum security; Grover gives a quantum miner a quadratic speed-up on proof of work (fairness, not funds). Simulation-extractability rests on the unproven assumption A-Q3 and the unbounded epoch recursion is heuristic (Q17, spec 08 §8.5–8.6).

All figures are design targets computed by the project's own analysis (`refimpl/soundness/`), with the permutation-based Merkle trees modelled as random oracles; the in-proof sponge and the MD2 node are the project's own constructions, and nothing has been externally audited (see Status).

## Status

**Source preview only.** This checkout does not announce a signed release, a public network,
release-key or maintainer rosters, or a confirmed private vulnerability-reporting channel.
It is under development and has not passed an external security audit. Do not use it with
real value; the public testnet genesis has not been selected here.

The initial developer's release-signing public key is `keys/initial-developer.slh.pub` (SLH-DSA-SHAKE-256s, SPKI DER SHA-256 `daabaf02…66d57f1`); its Ed25519 half, the signed `KEYS` / `MAINTAINERS` entries and validity dates are not published, so no release can be verified with it (`docs/release-verification.md`).

Soundness also rests on project-specific constructions that have had no external review:

- the in-proof rate-squeeze sponge (`RateSqueezeSponge`, 13-element Merkle digests): `crates/kd-circuit/src/q128.rs`, `docs/design/pq128-bht.md`;
- the MD2 tree node (D371; spec 08 §8.6 Q19): spec 01 §1.2, `docs/design/pq128-bht.md`;
- the vendored Plonky3 and Plonky3-recursion patches 0010–0020 (degree-16 field, rate-11 challenger, rate-squeeze gadgets): `vendor/patches/`, `docs/design/pq128-epoch.md`, `docs/design/pq128-bht-epoch.md`;
- the list-decoding (Johnson-regime) soundness analysis behind the query counts (D384, D386): `docs/design/pq128-jbr.md`;
- the open questions of spec 08 §8.5–8.6: A-Q3 (simulation-extractability, reduced to an explicit assumption), Q17 (unbounded-depth recursion), Q19 (the MD2 node): `spec/08-security.md`.

| | |
|---|---|
| working | node over PQ TLS 1.3 (`X25519MLKEM768`), Tor (stem transactions only, D380), a plain SOCKS5 `--proxy` for clearnet connections (D381), Dandelion++; compact-block budget, parallel verification of block proofs, pool capacities that follow the long-term median (D364–D366); node RPC over the same PQ TLS profile with node-key fingerprints and pinning (D158–D163); Q128 STARK proving and verification of transactions; wallet CLI, wallet RPC, egui light wallet `krado-lite`; fee tiers with automatic tier; split sending and consolidation; snapshot sync, `HISTORY` replay, `--state-only`; built-in miner, block-template RPC, Stratum bridge, patched xmrig; P2Pool `krado-p2pool` (D164–D171, D184); conformance vectors checked by independent Python references; fuzz targets for the untrusted-input decoders (`fuzz/`, `docs/testing.md`) |
| also working | real epoch proofs (D65 state-transition and chain proofs, 29 relations on the BHT hashes), `krado-aggregator` with positional payouts and the aggregator overlay, witness pruning; reproducible release tarballs (`scripts/release.sh`); end to end with real proofs: all eight phases on the earlier V1 parameters, phases 1–5 (payments, claims, pruning, fresh-node sync, restore) with a real aggregator on the current Q128 parameters (D396; an earlier run at D389 is kept as a record) (`docs/benchmarks/v1-e2e.md`) |
| not done | full end to end on the current Q128 parameters (after D390–D396; phases 6–8 — stall, reorganisation below a snapshot base, final agreement — have not run on any Q128 parameters; estimate 7–14 h); public testnet launch (D15: genesis time, Bitcoin block, `T_A`, seed nodes): `docs/testnet-launch.md`; current limitations: `docs/state-of-project.md` |
| measured | `docs/benchmarks/q128.md` (transaction proofs), `docs/benchmarks/epoch-q128.md` (epoch proofs, aggregator memory); older V1 measurements: `docs/benchmarks.md` |

Implementation status and unresolved limits: `docs/state-of-project.md`.

## Repository

| Path | Contents |
|---|---|
| `spec/` | protocol specification (start at `spec/README.md`, decision log) |
| `docs/` | architecture, progress, benchmarks, reviews, testing, dependencies, designs, simulations |
| `crates/kd-crypto` | primitives: encodings, KDF, SHA3-384 Merkle, 26-word seed, addresses (bech32m + F4Jumble + checksum), X-Wing, Poseidon1 (D191) with the rate-11 sponge `H` and the MD2 `node` |
| `crates/kd-core` | protocol types, canonical encodings, ids, statements, note tree, payee positions |
| `crates/kd-circuit` | transaction circuit (STARK, Plonky3): the Q128 proof system (`q128.rs`), the V1 benchmark baseline (`v1.rs`) |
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
| `vendor/` | vendored and patched Plonky3 / Plonky3-recursion, patch series (`vendor/patches/`) |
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
- Release archives (Linux x86-64 `generic` and `x86-64-v3`, Linux ARM64, Windows x86-64; no
  macOS): `scripts/release.sh`, [`docs/testnet.md`](docs/testnet.md) §1.1–1.4.
- Running a node, wallet, miner, aggregator and the light wallet; local devnet: [`docs/testnet.md`](docs/testnet.md).
- Light wallet `krado-lite` (build its separate repository with `cargo build --release`): [`docs/gui-lite/README.md`](docs/gui-lite/README.md).
- Heavy tests and how to run them: [`docs/testing.md`](docs/testing.md).
- Measurements: [`docs/benchmarks.md`](docs/benchmarks.md).
- Architecture: [`docs/architecture.md`](docs/architecture.md); dependencies: [`docs/dependencies.md`](docs/dependencies.md).

## Donations

Voluntary donations to the initial developers:

- Monero (XMR): `84GJbi1hHKNfvcXEnsabD3MjdNqC7ZT1CEHDXDjPA6PFNuaZP8DgBhkU8v3et6tcafMczSVVymHk5Ua1VLyACC3aT2UqvU4`
- Bitcoin (BTC): `bc1q3sv8qfet30cqv7llagpltqljzw7hqy2wvv5vjw`

These are the initial developers' own addresses, not a project fund: the protocol pays nobody for
development (no premine, no founders' reward, no dev fee), and the project itself holds no funds
before mainnet ([`CONTRIBUTING.md`](CONTRIBUTING.md), "Funding"; [`docs/governance.md`](docs/governance.md) §7.5).

## License

BSD-3-Clause (`LICENSE`, as Monero; D187). Third-party code keeps its own licence: RandomX
(`crates/kd-pow/randomx/`) BSD-3-Clause; the vendored Plonky3 crates and Plonky3-recursion
(`vendor/`) MIT OR Apache-2.0; the `contrib/xmrig/` patches GPL-3.0-or-later (not part of any
krado program). Dependencies and their licences: [`docs/dependencies.md`](docs/dependencies.md).
