# Public testnet launch checklist

The exact steps to launch the public testnet once the user decides to (D15, spec 05 §5.11).
Nothing here is automated: every step is an operator action with a check. Mainnet follows the
same procedure with the mainnet constants (and the open review items of `docs/state-of-project.md`
resolved first).

Roles: **launcher** (the user: picks and announces the parameters, cuts the release), **seed
operators** (run the seed nodes), **aggregator operator(s)**. One person may hold all roles.

## 0. Decisions to take first (user)

| item | where it ends up | notes |
|---|---|---|
| `GENESIS_TIME` (Unix seconds, UTC) | `crates/kd-node/src/config.rs` `Network::params` (testnet), `crates/kd-wallet/src/wallet.rs` `WalletConfig::preset("testnet")` | ≥ 7–14 days after the announcement; blocks with an earlier timestamp are impossible (05 §5.6) |
| `H_btc` (a Bitcoin block **height**) | announcement; its **hash** goes into the genesis | a height expected to be mined shortly before `GENESIS_TIME` (e.g. ≈ 6–12 h before; 6 blocks per hour) |
| initial difficulty `N` (gives `T_A` and the testnet minimum difficulty) | `crates/kd-consensus/src/params.rs` `TESTNET_DIFFICULTY` | D146/D147, see §2.3: 120 s × the measured hash rate of the miners committed to mine from `GENESIS_TIME`; the default until measured is `2^22` (≈ 35 kH/s) |
| final software version (commit / tag) | announcement | the release that is built in §3 except for the genesis hash and the seed list |
| seed operators and their addresses | `crates/kd-node/src/seeds.rs` `TESTNET` | run by the founders, **onion-only**, 2–4 entries per list (owner decision 2026-11-15 on O4/O6; D127, D178) |
| aggregator operator(s) | — | at least one, from the first epoch on (otherwise nothing is claimed or pruned, 05 §5.10); run by the founders, onion-only (O4/O6) |
| overlay seed endpoints (onion) | `crates/kd-aggregator/src/seeds.rs` `TESTNET` | the launch aggregators' onion overlay endpoints with their ports (D185) |
| ~~short addresses removed~~ | the whole stack | **done** (D132, 2026-10-23): no short addresses or registry on the testnet |
| open review items | `docs/state-of-project.md` | the implementation details v1 decisions up to D124 were accepted on 2026-10-22 (D126's derived values, chosen after that review, on 2026-11-19, O19); D127–D173 on 2026-11-15 (O1: accepted where they match Monero, are equivalent, or have no analogue and are sound; the deviations were decided as D176–D186); the implementation details recorded after that review in `docs/state-of-project.md` were accepted on 2026-11-19 (O19), including the D196 adaptation details (P2Pool zones; spec/README.md D196) |

## 1. Announcement (T − 7…14 days)

Publish (project site, mailing list, forum; signed by the launcher's key):

- network name `testnet`, P2P port 28480 (RPC 28481, local only), network id
  `KDF("network", "testnet", genesis_id, 32)` (06 §6.7, D134: it covers the genesis id, so it is
  known only once `H_btc` is mined, §2) = `crates/kd-p2p/tests/vectors/m9_p2p.json`
  `network_id` (entry `testnet`);
- `GENESIS_TIME` (Unix seconds and the UTC date), `H_btc` (height), the initial difficulty `N`
  with `T_A = ⌊MAX_TARGET / N⌋` and `POW_LIMIT = ⌊MAX_TARGET / ⌊N/16⌋⌋` (hex, 256 bit);
- the software version (git commit / tag) whose only later changes are the genesis hash, the
  seed list and the version string;
- the genesis derivation (spec 05 §5.11, below) so that anyone can recompute the genesis id;
- that the testnet coins have no value, that the software is not audited, and that the chain
  may be reset;
- the planned seed node addresses (if known) and the aggregator plan.

## 2. Genesis derivation and the constants to set

### 2.1 How the genesis is derived (05 §5.11)

The genesis block is fully deterministic: `version 1`, `height 0`, `timestamp = GENESIS_TIME`,
`prev_id = 0^32`, a coinbase `{version 1, height 0, no outputs, extra_nonce = hash(H_btc)}`, no
transactions, no epoch proofs, `tx_root`/`witness_root`/`epoch_root` per 05 §5.2,
`state_root = R_0` (a protocol constant), `fees = generated = epochs_proven = 0`, `weight` = the
smallest fixed point of `block_weight`, `nonce = 0`; no PoW. Its block id is the RandomX seed of
the first RandomX epoch. Implementation: `kd_consensus::state::genesis_block(params, crypto,
bitcoin_hash)`; the Python reference rebuilds it independently (`refimpl/kd_ref`,
`refimpl/check_m9_vectors.py` section `genesis`).

**Byte order of `hash(H_btc)` (D128):** the 32 bytes exactly as block explorers and
`bitcoin-cli getblockhash <H_btc>` print them (64 hex digits, decoded left to right). Example for
the check: `bitcoin-cli getblockhash 840000` prints
`0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5`; that string, hex-decoded, is
the `extra_nonce`.

### 2.2 Code changes (one commit, after `H_btc` is mined)

1. `crates/kd-node/src/config.rs`:
   - `Network::params()` → `Network::Testnet => Params { genesis_time: <GENESIS_TIME>,
     ..Params::testnet() }` (`Params::testnet()` derives `initial_target = ⌊MAX_TARGET / N⌋`
     and `pow_limit = ⌊MAX_TARGET / ⌊N/16⌋⌋` from `TESTNET_DIFFICULTY`, D146/D147; set `N`
     there, `crates/kd-consensus/src/params.rs`);
   - `Network::genesis_bitcoin_hash()` → `Network::Testnet =>` the 32 bytes of `hash(H_btc)`
     (write them with `hex_literal`-style byte arrays or a `const` decoded in a test; the
     placeholder today is `[2, 0, …]`).
2. `crates/kd-wallet/src/wallet.rs` `WalletConfig::preset("testnet")`: the same
   `genesis_time` and hash (its difficulty comes from `Params::testnet()` too) (the wallet computes and checks block 0 itself;
   krado-lite uses this preset too).
3. `crates/kd-node/src/seeds.rs` `TESTNET`: the seed addresses (§4), onion only at launch
   (O4/O6), e.g. `"<56 chars>.onion:28480"` (the list also accepts IP literals, never DNS
   names). The unit test
   `seeds::tests::compiled_lists_parse` rejects malformed entries.
4. `crates/kd-consensus/tests/m9_vectors.rs` `gen_genesis`: add the tuple
   `(<GENESIS_TIME>, <hash(H_btc)>)` (the genesis does not depend on `T_A` or `POW_LIMIT`,
   D129) so that the real testnet genesis becomes a conformance vector.
5. `crates/kd-p2p/tests/m9_vectors.rs` `genesis_cases`: the `testnet` entry gets the same
   `genesis_time` and hash (the network id covers the genesis id, D134; `kd-node`'s
   `network_ids_match_m9_vectors` fails until the vectors match the preset).
6. Version string: bump `version` in the root `Cargo.toml` workspace package (e.g.
   `0.1.0-testnet.1`).
7. `crates/kd-wallet/src/discovery.rs` `BOOTSTRAP_TESTNET`: the public RPC endpoints of the
   public RPC nodes of §4.1 (`kradod --rpc-onion-bind … --public-rpc <name>.onion:28481`, D136,
   D137; `docs/testnet.md` §2.5; not the seeds), each with the fingerprint of the node's onion RPC key (D162),
   e.g. `"<56 chars>.onion:28481#kdn1…"` (onion only at launch, O4/O6; the list also accepts
   IP literals, never DNS names). Each operator reads the fingerprint with
   `kradod --testnet … --print-rpc-fingerprint` (`docs/testnet.md` §2.6), which prints the URL
   to publish, `https://<56 chars>.onion:28481#kdn1…`; the list entry is that URL without
   `https://`. Wallets in automatic mode start from this list; while it is empty they say that
   no public node is known yet.

### 2.3 Choosing the initial difficulty `N` (D146, D147)

`N` = expected hashes per block at launch = 120 s × the summed RandomX v2 hash rate of the
miners committed to mine from `GENESIS_TIME`, measured just before the release with
`xmrig --bench=1M --algo=rx/xkd` on each of them (fast mode, with huge pages where the miner
uses them; `docs/testnet.md` has no huge-page guide yet, and the runs of
`docs/benchmarks/mining.md` used none). Use the measured sum, not rounded and not
padded (any integer works): being 2× off either way costs a few hours of fast or slow blocks,
being 16× too hard costs a day (`docs/design/parameters-q5-q9.md` §2.6). Until measured the
default is `N = 2^22` (≈ 35 kH/s, a few desktops plus the build server):

| expected hash rate at launch | `N` (hashes per block) | `T_A = ⌊MAX_TARGET / N⌋` | testnet `POW_LIMIT` (minimum difficulty `N/16`) |
|---|---|---|---|
| 8.7 kH/s | 2^20 | `U256::MAX >> 20` | `U256::MAX >> 16` |
| **35 kH/s (default)** | **2^22** | **`U256::MAX >> 22`** | **`U256::MAX >> 18`** |
| 140 kH/s | 2^24 | `U256::MAX >> 24` | `U256::MAX >> 20` |

The minimum difficulty `N/16` never binds while the hash rate stays above 1/16 of the estimate;
it limits the burst of catch-up blocks after an outage (D147). ASERT (half-life 17 280 s =
4.8 h) corrects a wrong estimate within hours; slow start (the first 10 080 blocks ramp the
reward up linearly, 05 §5.7) removes most of the advantage of an easy start.

**The launch miners, the project's own included, run from `GENESIS_TIME` on.** Block 1 has
`T_A` whenever it is found, but every second between `GENESIS_TIME` and the first block eases
block 2's target: starting 6 h late gives ≈ 65 blocks in the first hour of mining and 9 h until
the chain is back on schedule (§4, "Mining").

### 2.4 Regenerate and check the vectors

On the build server (never locally):

```sh
cargo test -p kd-consensus --test m9_vectors generate_vectors -- --ignored   # rewrites m9.json
cargo test -p kd-p2p --test m9_vectors generate_vectors -- --ignored         # rewrites m9_p2p.json
python3 -I refimpl/check_m9_vectors.py                                       # independent check
scripts/check.sh                                                              # full gate
```

`m9_p2p.json` depends on the testnet genesis through the network id and the `Hello` vectors
(D134); no other vector file does (epoch keys, `R_0` and the RandomX vectors are independent
of it). The epoch verifier keys do not depend on the genesis either.

## 3. Release build and checksums

```sh
git tag -s v0.1.0-testnet.1 && git push <origin> v0.1.0-testnet.1
LLVM_MINGW=… AARCH64_CROSS=… scripts/release.sh --all-platforms   # docs/testnet.md §1.1–1.4
cd dist/<version>-<git>/ && sha256sum -c SHA256SUMS
```

- The founders build the release reproducibly on at least two of their own, different machines
  (D195, owner decision 2026-11-19; each also from two clean checkouts at different paths,
  `docs/testing.md` "Release builds") and compare the archives bit for bit: the `SHA256SUMS`
  must be identical. Independent builders add their signatures later, as they appear.
- Publish the archives of D188: Linux x86_64 `generic` and `v3`, Linux aarch64, Windows x86_64
  `generic` and `v3` (each with its `krado-lite`; macOS is not built yet), `SHA256SUMS`
  **signed** by the founders with both key types of `docs/governance.md` §8.3 (Ed25519,
  `ssh-keygen -Y sign -n krado-release`, and SLH-DSA-SHAKE-256s; commands in its Appendix C),
  and the commit; `native` builds only for their builder. This is the testnet rule of D195
  (governance §8.2); a mainnet release needs at least 3 builders with identical `SHA256SUMS`,
  at least 2 of them neither Core members nor the tagger, without exception.
  Not in place yet: the builders' keys in `KEYS`, the pinned build image, the `git archive`
  source tarball in `SHA256SUMS` and the verification script (governance §8.1).
- The testnet release still refuses the mainnet (D189): every command runs with `--testnet`.
- Each tarball's `BUILDINFO` names the commit, toolchain and flags.

## 4. Seed nodes

The launch seeds are onion services run by the founders (owner decision 2026-11-15 on O4/O6).
Start them from the release tarball before `GENESIS_TIME` (they wait for the genesis time;
nothing can be mined earlier). Per seed, with the torrc of `docs/testnet.md` §2.3 ("Onion
service with per-client limits") and its public onion node options:

```sh
kradod --testnet --datadir /var/lib/krado \
    --tor-proxy 127.0.0.1:9050 \
    --onion-bind 127.0.0.1:28490 --onion-circuit-id \
    --onion-address <name>.onion:28480 \
    --tx-proxy-only --p2p-bind 127.0.0.1:28480 \
    --onion-peer <other seed 1>.onion:28480 --onion-peer <other seed 2>.onion:28480 \
    [--archive]                                     # on at least one seed (ARCHIVE + HISTORY)
```

- No inbound port is opened: the onion service reaches the node through the local Tor daemon;
  the trusted RPC (28481) stays on 127.0.0.1. The routing is Monero-like and fixed by the owner
  (2026-11-19): onion inbound, `--tx-proxy-only`, loopback binds.
- Seeds serve addresses only: no public onion RPC (owner decision 2026-11-19). The public RPC
  for light wallets runs as a separate node process with its own onion address (§4.1).
- Roles (06 §6.9, docs/testnet.md §2.1): every reference node advertises `FULL` and
  `SNAPSHOT`; a node that holds and replayed every body from genesis advertises `HISTORY`
  (every seed started at launch does); `--archive` adds `ARCHIVE` (all witnesses and epoch
  proofs: needed by archival sync and by tail-proof fetches, D115). Run `--archive` on at least
  one seed, better two on different operators. No seed should run `--state-only`.
- Seeds configure each other with `--onion-peer`, so they do not depend on the (still empty)
  seed list of their own binary.
- Mining: at least two seeds (or separate miners), among them the project's own miner, mine
  from `GENESIS_TIME` on (`--mine --miner-pd <pd> --mining-threads N`, or `kd-stratum` + xmrig,
  docs/testnet.md §6), so that the chain starts on time with the hash rate `N` was measured for
  (§2.3, D146).
- Check on each seed: `kradod: testnet genesis <id>` on stderr equals the published id
  (§6); `get_info` shows `inbound_peers`/`outbound_peers` > 0.

### 4.1 Public RPC nodes

The launch's public RPC endpoints (the `BOOTSTRAP_TESTNET` list of §2.2, D136, D162) are
separate `kradod` processes, not the seeds, each with its own onion service (its own
`HiddenServiceDir`), data directory and local ports (a second process on one host needs other
`--p2p-bind`, `--onion-bind`, `--rpc-bind` and `--rpc-onion-bind` ports), set up as `docs/testnet.md` §2.3 ("Onion service with
per-client limits") and §2.5 describe: P2P as a seed's (onion inbound, `--tx-proxy-only`,
loopback binds), plus `--rpc-onion-bind 127.0.0.1:<port> --rpc-allow-host <name>.onion
--public-rpc <name>.onion:28481`. Each operator publishes the URL that
`--print-rpc-fingerprint` prints (`docs/testnet.md` §2.6).

## 5. Aggregator and overlay seeds

On a large-memory machine, next to its own (preferably `--archive`) node. Roles (measured with the
default build on a shared 32-vCPU box, `docs/benchmarks/epoch-q128.md` §7.3–§7.5): a leaf prover
needs ≈ 30 GB per job, an inner or chain prover ≈ 57 GB per job (so `--jobs 2` below wants ≥ 128 GB),
key generation once 47.9 GB. A full epoch at 28 transactions per block is ≈ 584 box-hours, 25
32-vCPU boxes for 24 h, with the default build on a quiet box (computed, §7.8); an epoch with fewer transactions needs proportionally less. Start it as:

```sh
kd-wallet-rpc --testnet -w aggregator-payouts.db --rpc-bind 127.0.0.1:18490 &
krado-aggregator --testnet --rpc http://127.0.0.1:28481 \
    --payout-wallet-rpc http://127.0.0.1:18490 \
    --payout-wallet-token-file aggregator-payouts.db.rpc-token --jobs 2 --work-dir /var/lib/kd-aggregator \
    [--overlay open --overlay-listen 0.0.0.0:28482 --overlay-peer <other aggregator>:28482 \
     --overlay-proxy 127.0.0.1:9050]
    # or over Tor only (docs/testnet.md §7, D138): --overlay-onion-bind 127.0.0.1:28483
    #   --overlay-onion-circuit-id --overlay-onion-address <name>.onion:28482
    #   --overlay-onion-peer <other aggregator>.onion:28482
```

- The launch aggregators are run by the founders, onion-only (O4/O6): use the Tor-only form
  above.
- Build it with `scripts/release.sh --flavour native` on the aggregator machine itself (on a quiet
  32-vCPU box with AVX-512 at the D396 parameters the native build proved 5.5–6.2× faster than the
  default build: ≈ 98 box-hours, 5 boxes for a full epoch, computed; prove times per node:
  `docs/benchmarks/epoch-q128.md` §7.8).
- The first epoch (720 blocks ≈ 1 day) is claimable once `last(0) + EPOCH_MIN_DEPTH` is reached;
  claims go in epoch order. A pool of operators uses the closed group (`--overlay coordinator` /
  `--overlay helper --follow-assignments-from <coordinator>`, `--overlay-closed`).
- **Overlay seeds** (06 §6.10.1, D185): fill `crates/kd-aggregator/src/seeds.rs` `TESTNET` with
  the onion overlay endpoints of the launch aggregators (`"<56 chars>.onion:<port>"`, the port
  included; `seeds::tests::compiled_lists_parse` rejects malformed entries). A participant asks
  a seed for addresses only while it has no peers and then disconnects (as the node's seeds,
  D178); onion seeds need `--overlay-proxy`. Until the list is in a release, publish the
  endpoints in the announcement; participants pass them with `--overlay-seed-node` (or
  `--overlay-onion-peer` to keep them as peers).
- Keep the overlay endpoint on a different address than the full node (06 §6.10) and run it
  over Tor where possible (the overlay links IP addresses to payout `pd`s).

### 5.1 P2Pool seeds (D184)

The founders run the launch pool nodes onion-only (owner decision 2026-11-15, O4): 2–4
`krado-p2pool --testnet --proxy 127.0.0.1:9050 --onion-bind 127.0.0.1:<port>
--onion-circuit-id --onion-address <name>.onion:<port>` nodes, each next to its own `kradod`,
configured to each other with `--peer`. Before the release that announces the testnet, put
their endpoints into `crates/kd-p2pool/src/seeds.rs` `TESTNET` (`"<56 chars>.onion:<port>"`,
onion only; `seeds::tests::compiled_lists_parse` rejects malformed entries). A new pool node
then finds them without `--peer` (krado-lite's P2Pool mode needs no manual peer). Check: a
fresh `krado-p2pool` without `--peer` reports `peers ≥ 1` in `get_status` within minutes.

## 6. Verification list (launch day)

| # | check | how | expected |
|---|---|---|---|
| 1 | genesis id, every binary | `kradod --testnet …` stderr line `testnet genesis <id>`; `curl … get_blocks {"from":0,"count":1}` → `id`; `kd-wallet-cli --testnet sync` succeeds against the node (the wallet checks block 0 against its own computation); krado-lite: wallet syncs | the same id from every seed, the release tarball, an independent rebuild, the wallet, and the Python reference recomputation (`refimpl/check_m9_vectors.py` genesis section with the published inputs) |
| 2 | checksums | `sha256sum -c SHA256SUMS` on the downloaded tarballs; signature check | OK |
| 3 | no blocks before the genesis time | seed logs; `get_info.height = 0` until `GENESIS_TIME` | height 0 |
| 4 | first blocks | `get_info` on every seed after `GENESIS_TIME` | heights grow, one `tip` on all seeds, block timestamps ≥ `GENESIS_TIME`, `target` moves with the hash rate (ASERT) |
| 5 | peers and roles | `get_net_stats`, `get_info` (`inbound_peers`, `outbound_peers`) | every seed connected to the others; `--archive` seed advertises `ARCHIVE` |
| 6 | first payment | two independent wallets: a first-contact payment, then a payment on the channel and a payment to a deposit address | balances exact on both sides after `COINBASE_MATURITY` (60 blocks) for mined funds |
| 7 | first epoch claim | after block 720 + `EPOCH_MIN_DEPTH` (60): aggregator log `epoch 0: submitted`; `get_info.epochs_proven ≥ 1`; the claiming block's coinbase carries the payee outputs | claim of epoch 0, then 1, … in order; `proof_lag_warning = false` |
| 8 | pruning | once the claim is `PRUNE_DEPTH` (1 440) deep: default seeds drop epoch 0's witnesses, the archive seed keeps them | `get_witnesses` of an epoch-0 block: pruned on default nodes, present on `--archive` |
| 9 | fresh-node sync | a new node with only the release's seed list (no `--peer`; with `--tor-proxy`, since the launch seeds are onion-only) | bootstraps from the seeds, syncs (from genesis before any deep claim; from a snapshot afterwards), same `tip`/`σ` |
| 10 | Tor | a node with `--tor-proxy --tx-proxy-only` and only onion seeds reachable | connects over Tor, its own transactions go out over Tor only |
| 11 | `--tor-only` node (D174) | `kradod --testnet --tor-proxy 127.0.0.1:9050 --tor-only` with the release's seed list (krado-lite's P2Pool mode starts its node this way, `docs/testnet.md` §8.1) | connects over Tor only, syncs to the seeds' `tip` |
| 12 | public RPC over TLS (D136, D158–D163) | `kd-wallet-cli --testnet --node auto --proxy socks5://127.0.0.1:9050 sync` with the release's `BOOTSTRAP_TESTNET`; then `--node https://<name>.onion:28481#kdn1…` of every launch node, and once with a wrong fingerprint | syncs from public nodes; every published URL works; the wrong fingerprint is refused (`docs/testnet.md` §2.6, §3.1) |
| 13 | P2Pool seeds (D184) | a fresh `krado-p2pool --testnet` with the Tor proxy and without `--peer` (§5.1) | `peers ≥ 1` in `get_status` within minutes |

## 7. After the launch

- Fill the seed list (`kd_node::seeds::TESTNET`) if it was not ready for the genesis release
  and cut a follow-up release: seeds are not consensus, so old and new binaries share the chain
  (the genesis id must not change).
- Checkpoints in each release (D179, as Monero's `checkpoints.cpp`): fill
  `kd_node::checkpoints::TESTNET` with `(height, block id)` pairs of blocks buried far below
  the undo horizon, at most `MAX_CHECKPOINT_SPACING` (10 000) blocks apart from genesis on,
  and `TESTNET_MIN_WORK` with the cumulative work of the block at the highest checkpoint
  (hexadecimal). Take both from several independently synced nodes. Checkpoints are local
  policy, not consensus: old and new binaries share the chain.
- Monitor: proof lag (`get_info.proof_lag`), orphan rate, bandwidth (`get_net_stats`), RAM of
  the aggregators, bans in the logs.
- A chain reset (new genesis) needs a new announcement with a new `GENESIS_TIME` and `H_btc`.
