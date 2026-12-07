# Architecture (v1)

Implementation architecture of the protocol in `spec/`. Binding for all crates; change it here first.

## Crate graph

```
kd-crypto ──► kd-core ──► kd-consensus ──► kd-circuit ──► kd-epoch (vendor/plonky3-recursion)
kd-tls ──► kd-p2p ──► kd-agg-net
kd-node      ◄── kd-consensus, kd-circuit, kd-epoch, kd-storage, kd-p2p, kd-tls, kd-agg-net, kd-pow, kd-split
kd-wallet    ◄── kd-core, kd-consensus, kd-circuit, kd-pow, kd-tls
kd-wallet-cli, kd-wallet-rpc, krado-lite (separate repository)   ◄── kd-wallet
kd-aggregator ◄── kd-epoch, kd-agg-net, kd-node
kd-stratum   ◄── kd-core, kd-pow
kd-p2pool    ◄── kd-consensus, kd-p2p, kd-pow, kd-split, kd-stratum
kd-alloc (the programs' global allocator), kd-buildinfo (build dependency of the programs)
```

Direct workspace dependencies from the `Cargo.toml` files (`kd-crypto` and `kd-core` omitted
where a crate already depends on a crate that depends on them). `kd-storage`, `kd-pow`,
`kd-split`, `kd-tls`, `kd-alloc` and `kd-buildinfo` depend on no workspace crate.
The separate `krado-lite` repository is its own Cargo workspace; its library and patched proof-system dependencies pin one exact public core Git commit.

| Crate | Responsibility | Notes |
|---|---|---|
| `kd-crypto` | primitives: encodings, varint, KDF/KDF_F, SHA3-384 helpers and Merkle (48-byte ids, D340), Poseidon1 instance (D191; the rate-11 / capacity-13 protocol sponge `H`, D368; the MD2 tree `node`, D371; `Sponge12` only for the V1 baseline), X-Wing wrapper, 26-word seed (D341), address codec | no protocol knowledge beyond spec 01/02 encodings |
| `kd-core` | protocol data types and their canonical encodings: field element, `Digest`, `WideDigest`, keys (`SpendingKey`, `Fvk`, `Ivk`), addresses, `Note`, channels, `Output`, `Tx`, `Witness`, `Coinbase`, `Header`, `Block`, `EpochProof`; `txid`, `wtxid`, `block_id`; the transaction **statement** (04 §4.2) built from a `Tx` + resolved anchor root + implied fee; note-tree (MD2 `node`, frontier, path) | hand-written canonical encoders/decoders; serde only behind a feature for RPC |
| `kd-circuit` | transaction circuit (both shapes): `StarkProver` / `StarkVerifier` on the Q128 proof system (`q128.rs`: degree-16 challenge field `X^16 − 3`, `RateSqueezeSponge` 13-element Merkle digests, rate-11 challenger, FRI `q128::PARAMS`, D350, D384); `v1.rs` keeps the former V1 geometry as a non-consensus benchmark baseline; epoch proofs delegated to `kd-epoch` through `EpochProofVerifier` | the only crate that depends on the proof framework |
| `kd-consensus` | params and integer math (`asert`, `reward`, `weight`), `ChainState` and block validation (`ChainState::apply_block` → `BlockUndo`, `check_block`, undo) | pure: no I/O, no async, no RandomX; PoW result and proof verification injected via traits |
| `kd-pow` | RandomX (project configuration), seed height | FFI; unsafe confined to it |
| `kd-storage` | persistent stores on `redb`: headers, permanent block data, witnesses (prunable), epoch proofs, state (note-tree frontier per block and roots window, nullifier set, counters), undo records, indexes (tx location) | implements the state traits used by `kd-consensus` |
| `kd-tls` | the post-quantum TLS profile (TLS 1.3 only, `X25519MLKEM768` only, D163 cipher suites) shared by the P2P transport, the node RPC server and the wallet's RPC client; node RPC key fingerprints `kdn1…` and pinning (D158–D163) | feature `server` for the node side |
| `kd-p2p` | TLS 1.3 transport (the `kd-tls` profile, ephemeral self-signed certs via `rcgen`, no cert verification), framing, message codec (06 §6.2), peer manager, Dandelion++, Tor via its SOCKS5 proxy (I2P removed, D139) | `tokio` |
| `kd-node` | daemon: chain manager (fork choice, reorg via undo), mempool (06 §6.3), block template + built-in miner, JSON-RPC (`jsonrpsee`), sync | binary `kradod` |
| `kd-wallet` | wallet-lib: key hierarchy, scanning (tag index, first contact, coinbase, spends), note store and note witnesses, counters, coin selection, tx building and proving, recovery, payment proofs | talks to a node over JSON-RPC |
| `kd-wallet-cli`, `kd-wallet-rpc` | binaries over `kd-wallet` | |
| `kd-epoch` | epoch aggregation circuit (04 §4.5): leaf/inner relations over the vendored Plonky3-recursion (patches 0013–0020) on the Q128 node geometry with the BHT hashes computed in-circuit (D376; node parameters `NodeParams`, D386), pinned verifier keys, `EpochProver`, `EpochVerifier` (plugged into `kd_circuit::StarkVerifier`) | consensus-critical; keys pinned |
| `kd-aggregator` | follows a node over JSON-RPC (native chain data, `kd_epoch::native::ChainTracker`), proves the D65 transition tree `T_E` ahead of time and the chain proof `C_E` in epoch order with the D65/D76 relations of `kd-epoch` (resumable work directory), submits the epoch proofs with their positional payee lists; solo or as an overlay participant (`kd-agg-net`) | library + binary `krado-aggregator` |
| `kd-agg-net` | aggregator overlay (06 §6.10, non-consensus): canonical work packing and payee positions, claims and leases, node-proof exchange over the `kd-p2p` transport, network zones and seeds (D185), hashcash stamps (D186) | library |
| `kd-stratum` | solo Stratum bridge: daemon templates → xmrig-dialect jobs (per-job extra-nonce in the upper header-nonce half), vardiff, light-mode share verification, block submission (07 §7.8, D54) | binary `kd-stratum`; separate process so untrusted miner traffic stays out of the node |
| `kd-p2pool` | P2Pool (06 §6.12, non-consensus, D164–D171, D184): share chain, PPLNS window, payout split (with `kd-split`), Tor-only overlay on the `kd-p2p` transport with network zones (D196), Stratum job source | library + binary `krado-p2pool` |
| `kd-split` | P2Pool payout split (06 §6.12.5, D166), shared by `kradod`'s templates (`miner_split`) and `krado-p2pool` | no dependencies |
| `kd-alloc` | global allocator of the programs: mimalloc on musl targets (the static Linux releases, D188), the system allocator elsewhere | opted into by each program's `main.rs` |
| `kd-buildinfo` | build-script helper of the program packages (kd-node, kd-wallet-cli, kd-wallet-rpc, kd-stratum, kd-aggregator, kd-p2pool, wallet-lite): `KRADO_VERSION` = `<version> (<git commit>)` for `--version`; for Windows targets the icon and version resource (`windres`) (D188) | build-dependency only; no dependencies |

## Key interfaces

```rust
// kd-core
pub type Digest = [u8; 36];               // 9 field elements, canonical (field fixed by D19; D337)
pub type WideDigest = [u8; 52];           // 13 field elements (D369)
pub type ProofDigest = [u8; 52];          // 13 field elements (D370)
pub struct TxStatement { pool_id: u32, root: WideDigest, nullifiers: Vec<Digest>, cm_out: [WideDigest; 2], fee: u64, txid: Id }  // Id: SHA3-384, 48 bytes (D340)
pub trait TxProver { fn prove(&self, statement: &TxStatement, witness: &TxWitnessData) -> Result<Proof, ProveError>; }

// kd-consensus
pub trait ProofVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool;
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool;
}
impl ChainState {
    pub fn apply_block(&mut self, crypto: &impl ConsensusCrypto, verifier: &impl ProofVerifier,
                       block: BlockInput<'_>) -> Result<BlockUndo, BlockError>;
}

// kd-circuit: StarkProver (implements TxProver), StarkVerifier (implements ProofVerifier;
// epoch proofs are delegated to a plugged-in EpochProofVerifier)
pub trait EpochProofVerifier { fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool; }

// kd-epoch: EpochVerifier (implements EpochProofVerifier, self_check against VK_C), EpochProver
```

Abridged from the code (`crates/kd-core/src/types.rs`, `statement.rs`, `witness.rs`;
`crates/kd-consensus/src/state.rs`; `crates/kd-circuit/src/stark.rs`;
`crates/kd-epoch/src/verifier.rs`, `prover.rs`), which is authoritative.

## Data flow

- **Block arrival:** p2p → node chain manager → header checks + PoW (`kd-pow`, light VM) → body fetch / compact reconstruction → `validate_and_apply` in a storage transaction → on a heavier competing chain: undo to the fork point, apply the new branch; on failure restore.
- **Transaction arrival:** decode → cheap checks (encoding, anchor window, nullifiers vs. state and mempool) → proof verification on the `rayon` pool → mempool → relay (Dandelion++ stem/fluff).
- **Mining:** template = best mempool transactions by fee tier under the weight limit, coinbase with payouts → RandomX fast VMs on N threads → found block → local apply → announce.
- **Pruning:** after an epoch proof is `PRUNE_DEPTH` deep, delete that epoch's witnesses.
- **Wallet:** polls `get_blocks(from, to)` (permanent data) → scanning → note store; builds the note-tree witnesses for its own notes from the commitment stream; proves locally; submits via `send_raw_transaction`.

## Concurrency

`tokio` for network and RPC; consensus validation and storage writes run on a dedicated blocking thread (single writer); proof verification and proving on `rayon`; RandomX one VM per thread.

## Persistence

`redb` (pure Rust, ACID). One database per node with tables listed above. Undo records are kept for the last `max(ANCHOR_WINDOW, COINBASE_MATURITY, 2·EPOCH_LEN)` blocks (deeper reorgs are refused and reported as local policy, not invalidity: the branch leaves fork choice and the peers that build on it are not penalised; the checkpoints and minimum chain work of each release, D179, keep a fresh node off a cheap chain it could not leave). Wallet uses its own `redb` file.

## Testing layers

1. Unit + property tests per crate (`proptest`).
2. Test vectors cross-checked by `refimpl/` (Python, independent).
3. Circuit negative tests (one per constraint).
4. In-process devnet integration tests (`kd-node` test harness: N nodes in one process over localhost TLS, fast params `Params::devnet()`).
5. Multi-process devnet scripts (`scripts/devnet.sh`) and soak tests on the build server.
