# krado pending implementation details decisions vs. Monero practice

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Base: `main` at historical-commit-022 (`docs/state-of-project.md`, `spec/README.md`, `spec/06-network.md`, `docs/testnet.md`).
Monero sources were read on 2026-11-15 from `monero-project/monero` master (unless noted), `SChernykh/p2pool` master and
`monero-project/monero-gui` master. Paths below are relative to those repositories (`monero:`, `p2pool:`, `gui:`).

Verdicts: **MATCHES** (same choice) · **EQUIVALENT** (same intent and effect, different form) · **NO-ANALOGUE-SOUND**
(Monero has nothing comparable; the choice holds up on its own) · **DEVIATES** (Monero does it differently; the
Monero-like option is given) · **QUESTIONABLE** (the choice has a weakness regardless of Monero).

Owner decisions taken today that change items below: licence BSD-3-Clause; **network zones isolated like Monero**
(per-zone peer list, identity, TLS key); checkpoints in releases; public/onion RPC restricted like `--restricted-rpc`;
**launch infrastructure onion-only, run by founders**; P2Pool spec items implemented; **HINT flooding protection
before the testnet**; D131: no 16-transaction cap, "send all" sends everything; D158 (a): add the 10 s wrapper.

---

## D127 — built-in seed nodes

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Seed list form | Compiled `host:port` lists (IP literals, `.onion`), no DNS names, empty until launch | Clearnet: DNS seeds with DNSSEC check plus hard-coded IP fallback; DNS seeds switched off under `--proxy` unless `--proxy-allow-dns-leaks`. Tor zone: hard-coded onion seeds (`monero: src/p2p/net_node.inl` `get_dns_seed_nodes`, `get_seed_nodes(zone::tor)`, `init()`) | EQUIVALENT | With today's decision (onion-only launch infrastructure) the list is onion addresses, the same as Monero's hard-coded Tor-zone seeds. DNS seeds would not apply. |
| When seeds are used | Only while the address book is empty | When the zone's white list is empty, or when no outbound connection could be made (`net_node.inl` `connections_maker`: `!get_white_peers_count() && !connect_to_seed(...)`, "Failed to connect to any, trying seeds") | EQUIVALENT | — |
| Seeds and configured peers | Any configured peer (`--peer`, `--onion-peer`) disables seeds | Only `--add-exclusive-node` (or `--offline`) disables seeds; `--add-peer` / `--add-priority-node` keep them as a fallback (`net_node.inl` `connect_to_seed`: `if (... m_offline \|\| !m_exclusive_peers.empty())`; `docs/ANONYMITY_NETWORKS.md`) | DEVIATES | Monero-like: only an "exclusive peers" mode (private devnets) disables seeds; a node with an ordinary configured peer that is down still falls back to seeds. Cost: an option for exclusive peers, if kradod lacks one. |
| What a seed connection is | Seeds become learned addresses of their own source group and are dialled like any learned peer, so they can stay connected as ordinary outbound peers | Seed connections are one-shot: handshake, take the peer list, disconnect (`net_node.inl` `connect_to_seed` → `try_to_connect_and_handshake_with_new_peer(addr, true)`, `just_take_peerlist`) | DEVIATES | Monero-like: fetch the peer list from a seed and close the connection. The founders' seed nodes then do not stay long-term outbound peers of every new node, which means less load, less visibility into new nodes and less eclipse power. Cost: small (one connection kind). |
| `--tx-proxy-only` and clearnet seeds | No clearnet seed at all (neither direct nor through a Tor exit); Tor-only nodes (D174) reach them through exits | `--tx-proxy` does not affect seeds; `--proxy` sends all clearnet traffic (seeds included) through the proxy (`ANONYMITY_NETWORKS.md` "Behavior") | EQUIVALENT | Moot after today's decision (no clearnet seeds at launch). D174 matches Monero's `--proxy`. |
| Seed operators (open question) | — | Volunteer/community seeds | — | Resolved by today's decision (founders, onion-only). |

## D128 — genesis byte order, devnet-only genesis overrides

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Bitcoin hash byte order in the genesis | Displayed (explorer) byte order, copy-paste safe | No analogue: the genesis is a fixed `GENESIS_TX` and `GENESIS_NONCE` per network (`monero: src/cryptonote_config.h`). Monero prints its own hashes in raw byte order. | NO-ANALOGUE-SOUND | — |
| `--genesis-time` / `--genesis-btc-hash` only on devnet | Refused on mainnet and testnet before any file is opened | Monero cannot override a genesis on any network. Test-only knobs (`--fixed-difficulty` "used for testing", `--regtest`, `--keep-fakechain`) exist for test chains (`src/cryptonote_core/cryptonote_core.cpp`) | EQUIVALENT | — (krado is stricter: the knobs exist only on the devnet). |

## D129 — devnet initial difficulty

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| `--initial-difficulty N` (devnet only, `N ≥ 512`), not in the genesis id | ASERT anchor `T_A = ⌊MAX_TARGET/N⌋` | `--fixed-difficulty` for test chains, outside the network id: regtest runs on the fakechain with the mainnet config (`cryptonote_core.cpp` `arg_fixed_difficulty`; `cryptonote_config.h` `NETWORK_ID`) | EQUIVALENT | — |

## D131 — split sending and consolidation (owner: like Monero, no 16-tx cap, "send all" sends everything)

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Split into several transactions, no cap | Owner decision: as many as needed | `create_transactions_2` has no cap on the number of transactions; the CLI asks "Your transaction needs to be split into %llu transactions…" (`src/simplewallet/simplewallet.cpp`) | MATCHES | — |
| "Send all" | Owner decision: everything | `sweep_all` sweeps every unlocked output in as many transactions as needed ("Sweeping %s in %llu transactions…", `simplewallet.cpp`) | MATCHES | — |
| Input selection for split payments | Greedy: the 8 largest spendable notes per transaction | Picks the least-related outputs (random among them, smallest when asked; `wallet2.cpp` `pop_best_value_from`, `pick_preferred_rct_inputs`) to avoid ring-signature linking heuristics | NO-ANALOGUE-SOUND | krado inputs are hidden by the proof (no rings, no decoys), so Monero's relatedness rule has no target. Largest-first minimises the number of transactions and so the fees, the proving time and the timing link. |
| Build all first, broadcast one after another, stop at a failure | Yes; CLI/RPC abandon the rest, GUI offers retry | Same: all `ptx` are built and confirmed, then committed in a loop. An exception stops the loop and the rest are not sent (`simplewallet.cpp` commit loop) | MATCHES | — |
| No randomised delays between split transactions | Not done | Committed back to back | MATCHES | — |
| History: one entry per own transaction; change and outputs to self not shown as incoming; `self_transfer` | Yes (amount shown = fee) | Change and outputs to the spending account are removed from incoming payments ("remove change sent to the spending subaddress account from the list of received funds", `wallet2.cpp` `process_new_transaction`) | EQUIVALENT | — |
| Consolidation: default 4 transactions, at most 16, smallest notes first | Capped | No dedicated "consolidate"; users run `sweep_all` to their own address (uncapped, every output) or `sweep_below <threshold>` (`simplewallet.cpp`) | DEVIATES | Monero-like: "consolidate all" with no transaction cap (as many as the notes need, like the owner's split-send decision), plus an optional "below amount X" filter. Cost: a large wallet may produce many self-transactions at once (timing link, proving time), which Monero accepts too. The default-4 "light" mode can stay as a convenience. |

## D134 — network id covers the genesis

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| `KDF("network", name, genesis_id, 32)` with two length-prefixed inputs | Derived from the genesis | Fixed 16-byte UUID `NETWORK_ID` per network type (`cryptonote_config.h`) | EQUIVALENT | Same role; deriving it from the genesis also separates devnets. Two inputs follow krado's KDF rule. |
| `--initial-difficulty` outside the id | Devnets that differ only in `T_A` connect and reject each other's blocks | `--fixed-difficulty` is not in the id either | EQUIVALENT | — |
| Mismatch = disconnect, no ban score | Plain disconnect | "WRONG NETWORK AGENT CONNECTED!": drop the connection plus one host-fail point (blocked after 10, `P2P_IP_FAILS_BEFORE_BLOCK`) (`net_node.inl`) | EQUIVALENT | — |
| `krado-aggregator` takes the genesis from its node | Reads block 0 over RPC and checks it | P2Pool also follows its monerod for chain data | NO-ANALOGUE-SOUND | — |

## D135 — public node RPC limits (approach and body limit are user decisions; values implementation details)

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Connections | 64 in total, 8 per client address (IPv4, IPv6 /64) | `--rpc-max-connections` 100, `--rpc-max-connections-per-public-ip` 3, per private IP 25 (`cryptonote_config.h` `DEFAULT_RPC_MAX_CONNECTIONS*`, `src/rpc/core_rpc_server.cpp`) | DEVIATES | Monero-like: 100 in total and 3 per public client address. With D137 the per-address values also apply per Tor circuit, so 3 per circuit as well. Cost: a light wallet that opens more than 3 parallel connections to one public node gets refused; the wallet would need to pool connections. 64 vs 100 matters little; 8 vs 3 lets one client hold 2.7× more slots. |
| 4 requests in progress per client, HTTP 429 | Yes | No per-client request limit; RPC errors score the host (`add_host_fail`, `RPC_IP_FAILS_BEFORE_BLOCK` 3) | NO-ANALOGUE-SOUND | — |
| Deadlines | 10 s for headers (also the keep-alive idle timeout), body ≥ 16 KiB/s after 10 s, 30 s write stall | New remote connection 10 s, remote idle 5 min (`contrib/epee/include/net/abstract_tcp_server2.inl` `NEW_CONNECTION_TIMEOUT_REMOTE`, `DEFAULT_TIMEOUT_MS_REMOTE`) | EQUIVALENT | Same 10 s start deadline. krado is stricter on idle and slow bodies. |
| Response bound `2·50·M_L`; loopback without per-client limits | Yes | Response soft limit 25 MiB (`DEFAULT_RPC_SOFT_LIMIT_SIZE`); private IPs get looser limits | EQUIVALENT | — |

## Windows x86_64 builds and packaging

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Toolchain | `x86_64-pc-windows-gnullvm`, llvm-mingw, cross-built on Linux, static C++ runtime | mingw-w64 (GCC) cross-build on Linux in Guix, reproducible (`contrib/guix/libexec/build.sh`) | EQUIVALENT | — |
| CPU baseline | Only `x86-64-v3` (AVX2/BMI2/FMA, Haswell or newer) is published, on Linux and Windows | Release binaries are generic x86-64; RandomX detects AVX2 at run time | DEVIATES | Monero-like: publish a baseline `x86-64` build (as the default or in addition). Without it, pre-2013 CPUs and the many recent Pentium/Celeron/Atom chips that lack AVX2 cannot run krado at all. Cost: one more artifact, and slower STARK proving in the baseline build (Plonky3's packed fields use AVX2); the v3 build stays the recommended download. |
| One zip with `kradod`, `kd-wallet-cli`, `krado-aggregator`, `krado-lite`; no `kd-wallet-rpc` / `kd-stratum` | Server tools left out | The Windows zip ships `monero-wallet-rpc.exe` with `monerod` and `monero-wallet-cli` | DEVIATES | Monero-like: also ship `kd-wallet-rpc.exe` (Windows users run services such as merchant tools). Its login/token file then needs an owner-only ACL like Monero's `tools::private_file::create`, which builds an explicit DACL (`src/common/util.cpp`). Cost: Win32 security API (unsafe code or `windows-sys`). |
| Token-file permissions on Windows | Inherited profile ACL | Explicit owner-only DACL (`util.cpp` `private_file::create`) | EQUIVALENT | Irrelevant while `kd-wallet-rpc` is not shipped; see the row above. |
| Default `kradod --datadir` | `./krado-data` relative to the current directory (also on Linux); krado-lite puts its node in `node-<network>` next to the wallet file | Absolute per-platform default: `~/.bitmonero` on Unix, `C:\ProgramData\bitmonero` on Windows (`util.cpp` `get_default_data_dir`); the GUI's node uses the same default unless the user sets one (`gui: src/daemon/DaemonManager.cpp`) | DEVIATES | Monero-like: one per-user default data directory (e.g. `~/.krado`, `%APPDATA%\krado` or `%LOCALAPPDATA%\krado`), shared by kradod run by hand and by krado-lite. Cost: a small code change. Today, starting kradod from another directory, or using several wallets in different folders, silently downloads another chain. |
| Wallet defaults (`%USERPROFILE%\krado\wallets`, settings in `%APPDATA%`) | Yes | GUI wallets in `Documents\Monero\wallets` / `~/Monero/wallets` | EQUIVALENT | — |
| krado-lite without a console window | `windows_subsystem = "windows"` | The GUI is a windowed app | MATCHES | — |
| Not code-signed | SmartScreen warns | Monero's Windows binaries are not Authenticode-signed; integrity comes from hashes signed by the release key | MATCHES | Publish signed `SHA256SUMS` like Monero's `hashes.txt` (check that the release process does it). |
| Symbols stripped | `strip = symbols` | Not checked in Monero's build script; no protocol effect | NO-ANALOGUE-SOUND | — |
| Console close ends `kradod.exe` without a graceful shutdown | Ctrl-C only | Same: the console handler handles only Ctrl-C/Ctrl-Break; other events are "Exiting without saving…" (`src/common/util.h` `win_handler`) | MATCHES | — |

## D136 — public-node discovery

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| Wire: protocol version 2, `RpcEndpoint`, `PublicNodes`, services bit `PUBLIC_RPC` | New messages; `Hello` and `Peers` unchanged | `--public-node` puts `rpc_port` into the handshake and into every peer-list entry, which is gossiped with the normal peer list (`net_node.inl` `set_peer_just_seen(..., rpc_port, ...)`) | EQUIVALENT | Same information, multi-hop. A separate message keeps the address encoding unchanged. |
| Gossip with an age per entry, 24 h expiry, 1024 entries | Yes | Peer-list `last_seen`, white list 1000 / gray 5000 (`cryptonote_config.h`) | EQUIVALENT | — |
| `get_public_nodes` returns a random sample ≤ 100 (default 32) | Yes | Returns every white/gray peer with an RPC port (`core_rpc_server.cpp` `on_get_public_nodes`) | EQUIVALENT | krado is stricter (less to harvest). |
| Onion endpoints served by the onion RPC listener with public limits; IP endpoints need `--rpc-allow-public` | Yes | `--public-node` requires restricted RPC; onion RPC goes through a separate hidden service to the restricted port (`ANONYMITY_NETWORKS.md` "Wallet RPC") | EQUIVALENT | With today's "restricted like Monero" decision the public binds also get the restricted method set. |
| Wallet node list (≤ 64, drop after 3 failures, rediscovery below 8 or every 6 h, Tor probe 9050/9150) | Yes | monerod's bootstrap daemon `auto` picks random public nodes among the least-failed (`release-v0.18: src/rpc/bootstrap_node_selector.cpp`) | EQUIVALENT | — |
| Tip cross-check with 3 nodes | Owner decision | No Monero analogue | NO-ANALOGUE-SOUND | — |

## D137–D140 — Tor hardening, onion limits, I2P removal, onion gossip

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| D137 Tor circuit ids (strict PROXY v1, loopback-only listeners) as the per-client identity; per-circuit limits; circuit bans ≤ 1 h | Yes | No per-circuit limits: `--anonymous-inbound <onion>,<ip:port>,<max>` caps inbound per zone only (`ANONYMITY_NETWORKS.md`); onion inbound cannot be banned | NO-ANALOGUE-SOUND | Stronger than Monero; strict parsing and loopback-only binds keep the header from bypassing limits. |
| D137 recommended torrc (`HiddenServiceMaxStreams`, PoW defence) | Documented | Monero documents only `HiddenServiceDir/Port` | NO-ANALOGUE-SOUND | — |
| D138 own onion address only in replies over Tor, own clearnet only over clearnet, never both; no address in the overlay `Hello`; explicit ports | Yes | Own anonymity address only to outgoing peers in the same zone (`net_node.inl`: "will add self to peerlist if in same zone as outgoing") | EQUIVALENT | — |
| D138 / D140 one address book for clearnet and onion; others' clearnet addresses may be relayed over Tor; a reply over Tor may list IP addresses when the node has no clearnet listener | Yes | Per-zone peer lists: a Tor connection carries only Tor-zone addresses (`net_node.inl` `network_zone`, `get_peerlist_head` per zone) | DEVIATES | **Already decided today** (zones isolated like Monero). Implement per-zone books for the node and the overlay; no question needed. |
| D139 `.i2p` as an invalid encoding, kind `0x11` and bit 5 retired | Yes | — (Monero supports I2P, with seeds and SAM: `net_node.inl` `get_seed_nodes(zone::i2p)`) | NO-ANALOGUE-SOUND | The detail is sound. Note: removing I2P itself (owner decision 2026-11-12) differs from Monero; not re-asked. |
| D140 only verified onion addresses relayed (handshake within 72 h) | Yes | Only white-list (handshake-verified) peers go into handshake and timed-sync peer lists (`net_node.inl` `get_peerlist_head(..., true)`) | MATCHES | — |
| D140 feelers every 2 min | Yes | Gray-peerlist housekeeping every 60 s: connect to a random gray peer, handshake, promote or drop (`net_node.h` `m_gray_peerlist_housekeeping_interval`, `net_node.inl` `gray_peerlist_housekeeping`) | EQUIVALENT | — |
| D140 own onion in `Hello` on outbound Tor connections too (stem relays learn it) | Yes | Same: the `--anonymous-inbound` address "will automatically be sent out to outgoing Tor/I2P connections so the peer can distribute the address" (`ANONYMITY_NETWORKS.md`; `net_node.inl` `outgoing_to_same_zone`) | MATCHES | — |
| D140 bounds (512 onion addresses, 64 unverified claims, forget after 5 failures) | Yes | White 1000 / gray 5000 per zone; failed addresses forgotten after 1 h (`P2P_FAILED_ADDR_FORGET_SECONDS`) | EQUIVALENT | — |

## D142–D144 — overlay quotas, relay holds, claim secrets

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| D142 `HELD`/`HINT` inventory quotas, order of alternatives, claimant preference | Yes | No analogue (aggregator overlay) | NO-ANALOGUE-SOUND | N12 (overlay-wide fake `HINT` flooding was "accept for the testnet") is overridden by today's decision: protection before the testnet. |
| D142 unusable proofs without penalty; claims extended only by verified proofs | Yes | No analogue | NO-ANALOGUE-SOUND | — |
| D142 RPC proof verifications ≤ half the CPUs, per-client backoff 1 s… 10 min, ≤ 4096 clients | Yes | Closest: RPC host-fail scoring and blocking (`core_rpc_server.cpp` `add_host_fail`) | NO-ANALOGUE-SOUND | — |
| D143 failed stem send of an own transaction: hold and retry with the same relay, never fluff it | Yes | With `--tx-proxy` an own transaction that cannot go out over the anonymity network "is kept for future broadcasting" (`ANONYMITY_NETWORKS.md`). Plain clearnet Dandelion++ tries the stem twice, then fluffs it (`src/cryptonote_protocol/levin_notify.cpp` `dandelionpp_notify`) | EQUIVALENT | Follows Monero's privacy rule for anonymity networks; stricter than monerod's clearnet fallback. |
| D143 refusal list cleared on every tip change | Yes | No such cache in Monero (Bitcoin Core does the same) | NO-ANALOGUE-SOUND | — |
| D144 16-byte claim secrets/ids, id binds only the secret, no penalty for unknown secrets, secret in `AggAssign`, overlay version 2 (v1 disconnected), in-memory secrets | Yes | No analogue | NO-ANALOGUE-SOUND | 2^128 preimage / ≈ 2^64 Grover against a claim that lives minutes to hours and is only a hint: enough. |

## D146–D150 — implementation of the Q5–Q9 parameters (values are owner decisions)

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| `SHORT_TERM_CAP` as a `Params` field | Per-network parameter | `CRYPTONOTE_SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR 50` constant (`cryptonote_config.h`) | EQUIVALENT | The value 10 is the owner's. |
| `M_L` growth under paid spam recorded as an open mainnet item | Yes | Same mechanism in Monero (long-term window 100 000 blocks, 1.4× step) and accepted there | EQUIVALENT | — |
| `TESTNET_DIFFICULTY` in one place, derived `T_A`/`POW_LIMIT` | Yes | No initial-difficulty parameter (LWMA-style window, first blocks at difficulty 1) | NO-ANALOGUE-SOUND | — |
| Simulation baselines kept explicit | Yes | — | NO-ANALOGUE-SOUND | — |

## D151–D157, D172, M3, D173 — signature slot, signer

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| D153 block layout and factored selectors | Yes | No analogue | NO-ANALOGUE-SOUND | Keeps the leaf profile; the coverage gap is closed. The independent Q18 review is still open. |
| D152 24-bit digest chunks unchanged | Yes | No analogue | NO-ANALOGUE-SOUND | — |
| D151 `nsk`/`ss` derivation, shared account index space | Yes | No analogue | NO-ANALOGUE-SOUND | — |
| At most one authorized account per transaction | Yes | No analogue | NO-ANALOGUE-SOUND | A limitation, not a risk; type-0 inputs may be mixed in. |
| D156 software signer `h = 16` (65 536 signatures, ≈ 1 min key generation), restore floor rounded to 64, warning below 64 leaves | Yes | No analogue | NO-ANALOGUE-SOUND | Each restore uses ≥ 512 leaves, so 16 allows over 100 restores plus normal use; `H_MAX = 20` remains for heavy users. |
| D157 / D173 signer checks every output opening and recomputes the change; high-water mark of self counters | Yes | Closest: Monero's Ledger/Trezor integrations show destinations and fee on the device and treat change to the wallet's own address as change (`src/device/`, `src/device_trezor/`) | NO-ANALOGUE-SOUND | A mark instead of a list is enough because self counters only grow; the `fsync` + rename discipline is correct. |
| M3 signer state in `<wallet>.signer` plus a copy in the wallet database, start from the higher one | Yes | No analogue | NO-ANALOGUE-SOUND | Protects against a wallet copied without its state file. |
| M3 restore floor applied at the first spend, after the sync | Yes | No analogue | NO-ANALOGUE-SOUND | — |
| M3 `signed` flag set before the signing request; released only when the signer proves nothing was released | Yes | No analogue | NO-ANALOGUE-SOUND | — |
| D172 owner-type byte first in `kdx`; `t = 2` rejected as unsupported | Yes | No analogue | NO-ANALOGUE-SOUND | — |

## D158–D161 — RPC TLS details

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| D158 (a) handshake deadline | Owner: one 10 s deadline from the connection's start (wrapper) | `NEW_CONNECTION_TIMEOUT_REMOTE 10000` ms (`abstract_tcp_server2.inl`) | MATCHES | — |
| D158 (b) fixed `403` for non-TLS bytes on the onion listener | `403` naming `https://` | `--rpc-ssl` defaults to `autodetect` (plain HTTP also served); with `enabled` a non-TLS client fails the handshake and is closed (`src/rpc/rpc_args.cpp`, `contrib/epee/src/net_ssl.cpp`) | EQUIVALENT | Only the error text differs; nothing is served over plain HTTP. |
| D159 certificate signed through rcgen's `SigningKey` with aws-lc-rs `PqdsaKeyPair` | Yes | Monero creates and stores its own RPC TLS key at first start (`core_rpc_server.cpp` `store_ssl_keys`); no ML-DSA | NO-ANALOGUE-SOUND | No home-made crypto; works around an rcgen limitation. |
| D161 conflict refused before connecting; `last_used` hourly; krado-lite Disconnect; wallet-rpc logs first uses | Yes | Monero wallets pin only with `--daemon-ssl-allowed-fingerprints`; no TOFU | NO-ANALOGUE-SOUND | Stronger than Monero. |

## D164–D171 — P2Pool (items 1–10 of pending-review)

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| 1 Retarget over a fixed count `min(W_MAX, height)` of shares with uncles | Yes | Same: `get_difficulty` walks `m_chainWindowSize` blocks with their uncles (`p2pool: src/side_chain.cpp`) | MATCHES | — |
| 2 Trimming and `Δt` | Keep points between the `⌊n/10⌋`-th smallest and largest timestamps; `Δt = max(t2 − t1, kept − 1, 1)` | `cut_size = (n + 9)/10` (i.e. `⌈n/10⌉`); `Δt = max(t2 − t1, index2 − index1)` (`side_chain.cpp` `get_difficulty`) | EQUIVALENT | Identical when `n` is a multiple of 10 and at most one point apart otherwise. The spec calls it "Monero's form": either use `⌈n/10⌉` for exact parity, or reword. No owner question. |
| 3 Uncles before the share; the uncle's penalty part credited only if the uncle is in the window | Yes | Same order; out-of-window uncles skipped ("Skip uncles which are already out of PPLNS window"), weight cap `K` main difficulties (`side_chain.cpp` `get_shares`) | MATCHES | — |
| 4 At most 256 miner outputs (spec text) | Text fix | P2Pool has no explicit output cap (bounded by the window) | NO-ANALOGUE-SOUND | — |
| 5 `MAX_SHARE_TXIDS = 6 144`, template option `max_txs` | Yes | Same idea: the template takes only as many transactions as fit `MAX_BLOCK_SIZE` (`p2pool: src/block_template.cpp`, `src/pool_block.h`) | MATCHES | — |
| 6 `check_template_header` returns `claims` and `seed`; `ShareTxs` carries the share id and indexes | Yes | P2Pool gets templates over monerod RPC/ZMQ; no such message | NO-ANALOGUE-SOUND | — |
| 7 Sync base accepted on decoding, PoW, linkage, header rules | Yes | Deep blocks "skipped verification … having so many blocks on top of this one means it was verified by the network" (`side_chain.cpp` `verify`) | EQUIVALENT | — |
| 8a Stratum on `127.0.0.1:3333` | Loopback | Defaults to `[::]:3333,0.0.0.0:3333` (all interfaces) (`p2pool: src/params.cpp`) | DEVIATES | Monero-like: listen on all interfaces so LAN rigs can connect without extra flags. Cost: the Stratum port is exposed on hosts without a firewall (krado-lite's own miner is unaffected). Keeping loopback is the safer default; the owner can choose. |
| 8b Status API JSON-RPC `get_status` on `127.0.0.1:3334` | Yes | P2Pool writes JSON files (`--data-api`, `--local-api`) | NO-ANALOGUE-SOUND | — |
| 8c Onion peers `<name>.onion:<port>`, 18485 assumed if missing | Yes | `DEFAULT_P2P_PORT_ONION` assumed (`p2pool: src/p2p_server.cpp`) | MATCHES | — |
| 8d Templates reserve 12 000 coinbase bytes; `min_tx_age` 10 s | 10 s, no exception | Only transactions received ≥ 5 s ago, or with a high fee (≥ 0.006 XMR) (`block_template.cpp`) | EQUIVALENT | Same rule, adapted: krado transactions are ≈ 100× larger (≈ 275 KB), so 10 s is reasonable. A high-fee exception could be added later. |
| 10 Fork choice by checked work; `MIN_SHARE_DIFFICULTY` for every share; `side_height ≤ 2^48` | Yes | On chains without a common ancestor in the window, P2Pool compares the summed difficulties of the stored blocks, not the claimed cumulative value (`side_chain.cpp` `is_longer_chain`); every share needs ≥ the minimum difficulty (`add_external_block`) | EQUIVALENT | — |
| 9 C ABI version 10 | Obsolete (D175) | — | — | — |

## krado-lite mining (owner decisions 2026-11-14; details)

| item | krado choice | Monero practice (source) | verdict | Monero-like alternative and cost |
|---|---|---|---|---|
| In-process Stratum client (TCP, or SOCKS5 for `.onion`) | Yes | The GUI starts P2Pool with its built-in miner (`--start-mining`) (`gui: src/p2pool/P2PoolManager.cpp`) | EQUIVALENT | Where the miner runs (in krado-lite) is the owner's decision. |
| Fast/light auto: fast if ≥ 3 GiB free, else light; fast falls back on allocation failure | Yes | monerod's miner allocates the full dataset and falls back to light mode if it cannot (`src/crypto/rx-slow-hash.c` `rx_set_miner_thread` → `rx_alloc_dataset`); P2Pool uses fast unless `--light-mode` | EQUIVALENT | krado adds a memory check that protects the user's PC. |
| Threads: half the logical cores | Yes | `threads: idealThreadCount / 2`, "Use half (recommended)" (`gui: pages/Mining.qml`) | MATCHES | — |
| Priority: Linux renice 10 per hashing thread; Windows whole process "below normal" while mining | Yes | GUI, P2Pool and xmrig change no priority by default (xmrig: optional `cpu-priority`) | NO-ANALOGUE-SOUND | Note: on Windows the wallet's own proving (sending) and UI also drop to below normal while mining. Acceptable. |
| `--tor-only` (D174) | All dials through Tor, loopback listener, clearnet seeds through exits | `monerod --proxy 127.0.0.1:9050 --p2p-bind-ip 127.0.0.1` ("Connect To IPv4 Nodes Over Tor Only", `ANONYMITY_NETWORKS.md`; DNS seeds off under the proxy) | EQUIVALENT | — |
| Supervision: stop on stdin close, kill after 10 s, restart after 2/10/30 s, give up at the 4th end within 10 min; stop order miner → pool → node | Yes | GUI stops monerod with `exit` and kills it after a timeout (`DaemonManager.cpp` `stopWatcher`); P2Pool is killed with `taskkill /F` / `pkill` (`P2PoolManager::exit`); no automatic restart | NO-ANALOGUE-SOUND | Cleaner than the GUI. |
| Node data in `node-<network>` next to the wallet file | Yes | GUI's monerod uses monerod's default data dir unless the user sets one (`DaemonManager.cpp`, `util.cpp` `get_default_data_dir`) | DEVIATES | See the Windows/data-dir row: one shared default data directory. |
| Use an already answering node on the default port | Yes | GUI detects and uses a running local daemon | EQUIVALENT | — |
| "Synced" = height grew by ≤ 2 blocks in 20 s, has a peer, ≤ 2 blocks below the wallet's node; no RPC field added | Heuristic | GUI: `daemonSynced = dTargetBlock > 1 && dCurrentBlock >= dTargetBlock`, with the daemon's `target_height` from peers (`gui: main.qml`); mining disabled until then ("Your daemon must be synchronized before you can start mining", `Mining.qml`) | QUESTIONABLE | Monero-like: add `target_height` (best height reported by peers) and/or `synchronized` to `get_info` and start mining when `height ≥ target_height`. The heuristic fails both ways: a slow sync (large proofs, Tor-only node) can grow ≤ 2 blocks in 20 s while far behind, so mining starts on a stale tip and wastes hash rate; a node on a lagging fork can look synced. Cost: one RPC field. |
| Offer "use my node for this wallet" once synced | Yes | P2Pool mining in the GUI requires the local node (`Mining.qml`: `daemonReady = daemonSynced && daemonRunning && !useRemoteNode`) | EQUIVALENT | — |
| Pool payout key: status API does not report it; if krado-lite did not start the pool node, it only warns that the pool must use this wallet's mining key | Yes | The GUI always starts its own P2Pool with `--wallet <this wallet's address>` (`P2PoolManager.cpp`) | QUESTIONABLE | Monero-like: krado-lite always starts its own pool node with the wallet's mining key and refuses (or asks) when the Stratum/status port is taken. Otherwise any local process on `127.0.0.1:3333/3334`, or the user's other pool node, receives the user's hash rate for another key with only a warning. Alternative: report `mining_key` on the loopback-only status API (the stated exposure is local only). Cost: small. |

---

## Already settled by today's owner decisions (no question)

- D138/D140: single clearnet+onion address book and clearnet addresses over Tor → per-zone books (zones isolated like Monero).
- D142 N12: overlay `HINT` flooding protection before the testnet (replaces "accept for the testnet").
- D127 open questions: who runs the seeds (founders) and clearnet seeds under `--tx-proxy-only` (moot: onion-only launch infrastructure).
- D131: no cap, "send all" sends everything; D158 (a): 10 s wrapper.
- Noted, not re-asked: I2P removal (D139) and block/transaction relay between onion and clearnet differ from Monero. Monero keeps I2P and uses anonymity networks only for transaction broadcast (`ANONYMITY_NETWORKS.md` "P2P Commands").

## For the owner

Only DEVIATES and QUESTIONABLE items. Each recommendation is the Monero-like option.

1. **Seeds, one-shot (D127).** Should a seed connection only fetch the peer list and then close, as in Monero (`just_take_peerlist`), instead of seeds becoming ordinary outbound peers? *Recommended: yes.* The founders' seeds then see and serve new nodes only briefly.
2. **Seeds and configured peers (D127).** Should only an "exclusive peers" mode disable seeds, as Monero's `--add-exclusive-node` does, so that a node whose configured `--peer` is down still falls back to seeds? *Recommended: yes.*
3. **Consolidation cap (D131).** Should consolidation have no transaction cap ("consolidate all", like `sweep_all` to self), plus an optional "below amount" filter like `sweep_below`, matching your no-cap decision for split sends? *Recommended: yes.* The default-4 quick mode can stay.
4. **Public RPC limits (D135).** Should the public RPC use Monero's values: 100 connections in total and 3 per client address (also per Tor circuit), instead of 64 / 8? *Recommended: yes.* The wallet then keeps ≤ 3 connections to a public node.
5. **CPU baseline (Windows/Linux packaging).** Should a generic `x86-64` build also be published (Monero's releases run on any x86-64), next to the recommended `x86-64-v3` one? *Recommended: yes.* Without it, CPUs without AVX2, including many current Celeron/Pentium/Atom chips, cannot run krado. Cost: slower proving in that build.
6. **`kd-wallet-rpc` on Windows.** Should the Windows zip also ship `kd-wallet-rpc.exe`, as Monero ships `monero-wallet-rpc.exe`, with an owner-only ACL on its token file like Monero's `private_file`? *Recommended: yes* (small unsafe Win32 code or `windows-sys`).
7. **Default data directory (kradod and krado-lite).** Should kradod use one absolute per-user default data directory (like `~/.bitmonero` / `C:\ProgramData\bitmonero`), shared by krado-lite's node, instead of `./krado-data` relative to the current directory and `node-<network>` next to each wallet file? *Recommended: yes* (e.g. `~/.krado`, `%LOCALAPPDATA%\krado`).
8. **P2Pool Stratum bind (item 8).** Should `krado-p2pool` listen for Stratum on all interfaces by default, as Monero's P2Pool does (`[::]:3333,0.0.0.0:3333`), so LAN rigs connect without flags? *Recommended (Monero-like): yes.* Keeping loopback is the safer alternative, and krado-lite is unaffected either way.
9. **krado-lite "synced" rule.** Should kradod report `target_height` / `synchronized` in `get_info`, with mining starting only when `height ≥ target_height`, as the Monero GUI does, instead of the "≤ 2 blocks in 20 s" heuristic? *Recommended: yes* (one RPC field). The heuristic can start mining on a far-behind node.
10. **krado-lite pool payout key.** Should krado-lite always start its own `krado-p2pool` with the wallet's mining key (refusing or asking if the port is taken), as the Monero GUI always starts P2Pool with `--wallet <address>`, instead of reusing an unknown pool node with a warning? *Recommended: yes.* The alternative is to report `mining_key` on the loopback status API and check it.
