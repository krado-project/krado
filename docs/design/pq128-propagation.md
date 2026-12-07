# pq128: block propagation, network zones and block time

Status: design note (answer to the owner), checked against the transaction proofs of D390–D392 and the epoch-proof bounds of D395 (rate 1/16, 133 queries, D384; no signature slot, D390; relay fixes D364-D366; Tor zone D380, `--proxy` D381). Doc only: nothing here changes code or spec. The first version (before D384) used the 285-query proofs (~1.1 MB), the second the D385 proofs with the signature slot (~0.6 MB); every number below is recomputed for the current set (`docs/benchmarks/q128.md` §9).
Labels: **measured** (where, how) / **computed** (from what) / **assumed**.

## Summary

- At Monero load (0.35 tx/s, **assumed**) krado moves ~0.17 MB/s of transactions per node (**computed**, 0.35 × 0.488 MB) — 1.4 Mbit/s, fine on clearnet, 12-23 % of one Tor circuit (**measured** 0.75-1.37 MB/s). Since D380 the Tor zone carries only stem transactions, so this load never runs over Tor peer links.
- Blocks do not need to carry that again: the announcement is a compact block (header, coinbase, epoch proofs, short ids), mempool transactions are matched and **not re-verified** (`Preverified`, crates/kd-node/src/node.rs:2416-2450, crates/kd-node/src/node/preverify.rs:149). With warm mempools a hop costs a few KB and < 1 s (**computed/assumed**).
- Blocks above 32 MiB do travel (permanent body + 32 MiB witness pages). The two propagation risks of the first version are fixed in the node (no consensus change): the partial-block budget counts only what the peer makes the node store, so a compact block of matched pool transactions reconstructs at any size and only one with > 102 *missing* transactions goes to a full download (D364, relay.rs:31-35, manager.rs:3986); proofs of unseen transactions are verified in parallel on all cores (D365, preverify.rs).
- A longer block time does **not** help: bytes/s are fixed, blocks grow with T, and the full-download delay grows with T too, so its stale rate (7 % at 100 Mbit/s, 50 % over one Tor circuit, **computed**; was 25 % / 82 % with the 285-query proofs and sequential verification) stays the same; only the already small fixed delays shrink (1.7 % → 0.8 % at 240 s). It costs a relaunch-class wave of ~15 constants and new epoch keys.
- The owner's zone model already exists and is the default: clearnet P2P between nodes, `--tx-proxy-only` (own txs over Tor), `--rpc-onion-bind` for wallets, `kd-wallet-cli --proxy`. The owner kept the Tor zone for stem transactions only (D380) and added a plain `--proxy` for clearnet connections (D381).
- **Recommendation:** keep T = 120 s; clearnet P2P + `--tx-proxy-only` + onion RPC as the standard node (option B); the relay fixes of option A are in the tree (D364-D366) — what remains is measuring cases a-e and a 173-transaction (~84 MB) compact block on a shaped devnet before deciding anything about T (option E).

## 1. Block relay: what is announced, what is fetched, what is verified again

Sources: the tree at D392. Times per transaction: verify 39 / 49 ms on one thread (2→2 / 8→2, default x86-64 target, **measured** on a quiet, shared 32-vCPU x86-64 box with AVX-512 at the D396 parameters, docs/benchmarks/q128.md §10; 71 / 88 ms on the loaded box of §9); proof ≤ 0.488 / 0.591 MB (**measured**, `LARGEST_SAMPLED_PROOF` 487 730 / 590 530 B, crates/kd-consensus/src/params.rs:54; `WITNESS_MAX` 540 672 / 653 312 B, params.rs:57-60, 373). A 2→2 transaction with its witness is ~0.49 MB (487 735 + 211 B).

**What the announcement carries.** `CompactBlock` (crates/kd-p2p/src/message.rs:636-647): header, coinbase, the block's epoch proofs (0..4), a sender-chosen salt and one short id per transaction (`short_id(nonce, wtxid)`). Its largest valid size is `MAX_VALID_COMPACT_BLOCK_LEN` = 21 914 087 B (message.rs:131-143, D363, D372, D395), almost all of it the up to 4 epoch proofs, each bounded by `MAX_EPOCH_PROOF_BYTES` = 3 955 917 B (crates/kd-core/src/types.rs:29; measured sizes ≈ 3.45–3.59 MB and the derived bounds: docs/benchmarks/epoch-q128.md §7.4, §7.6); a block without epoch proofs is a few KB (header + coinbase + 42 short ids, **computed**). A node pushes it to every ready peer that does not know the block yet, with a fresh salt per peer (`announce_block`, crates/kd-node/src/net/manager.rs:3827-3858), after it has stored and connected the block itself (store-and-forward, no relay before validation).

**What the receiver does** (`on_compact`, manager.rs:3862-4016):
- already downloading it → only adds a source (3867); header linkage + RandomX PoW before anything is allocated (3878-3881); not more work than our best → ignored (3919); more short ids than fit in a block → full download (3923-3926);
- matches short ids against mempool, the stem transactions the announcing peer knows we hold, and the transactions of our own recent blocks (3942-3957, spec 06 §6.4, D56); matched pool transactions are kept as `(txid, wtxid)` references, not copies (D364, relay.rs:184-207);
- all matched → `submit_compact` at once (3971-3983); missing part alone over the per-peer budget → full download (3986, D364); otherwise `GetBlockTxs` with the missing indexes to the same peer (4000-4015), answered by `BlockTxs` (crates/kd-node/src/net/peer.rs:1205-1221, filled in `on_block_txs` manager.rs:4076-4127); wrong data → fallback to the full block, `BlockData` + `GetWitness` (4117);
- a partial block over its RAM budget is dropped and downloaded in full instead (`compact_dropped`, manager.rs:4019-4026; see §2); a matched transaction that left the pools before completion also falls back to the full download (relay.rs:206-207).

**Is a proof verified twice?** No for pool transactions, yes for the rest. `connect` builds a `Preverified` verifier (crates/kd-node/src/node.rs:2416-2450, type at crates/kd-node/src/node/preverify.rs:149): a block transaction whose txid is in the mempool or stem pool *and* whose wtxid equals the pool entry's is accepted without running the STARK verifier (the pair statement/proof is still compared). This is the "verification cache keyed by wtxid"; it is the pools themselves, nothing is kept for evicted or never-seen transactions. `ChainState::validate` still asks for every proof in a sequential loop after all cheaper checks (crates/kd-consensus/src/state.rs:1115-1124), then the epoch proofs (state.rs:1126-1132); since D365 the node answers the first such request by verifying all unseen proofs of the block in parallel on `std::thread::scope` threads, one per core (preverify.rs:1-28, threads = `available_parallelism`, preverify.rs:60), and takes a result only for the identical (statement, proof) pair; failed pairs go through the ordinary verifier, so an invalid block fails at the same index. The node lock is held for ⌈k / threads⌉ verifications instead of k. Transactions arriving in `BlockTxs` take this path, not the mempool verifier pool (whose threads = all cores, net/mod.rs:893).

**Validation time per hop** for a block of N transactions, k of them not in the mempool (**computed**, 43.8 ms = mean of 39.1 / 48.6, **measured** on one thread of a quiet box; parallel column: 8 cores **assumed**, ⌈k / 8⌉ × 0.0438 s):

| case | proof verification, sequential (before D365) / parallel (D365) | other work |
|---|---|---|
| all N in mempool (k = 0) | 0 | header/PoW, state transition, two redb batches (not measured; **assumed** < 1 s) |
| k missing | k × 0.0438 s (k = 5 → 0.22 s) / 0.04 s | + one round trip and k × ~0.49 MB transfer |
| none in mempool, N = 41 (mean) | 1.8 s / 0.26 s | + 20.0 MB transfer |
| none in mempool, N = 173 (Monero max) | 7.6 s / 0.96 s | + 84 MB transfer |
| block with epoch proofs | + epoch verification, 234–242 ms per proof (docs/benchmarks/epoch-q128.md §7.4) | + up to 4 × ≤ 3.96 MB in the announcement |

So in the normal case (transactions already relayed, §3) a hop costs a few KB, one round trip and well under a second of CPU; the expensive case is a block whose transactions the node has not seen. Its CPU part was sequential in the first version of this note; with D365 it uses all cores (measured with the D365 change: 24 Q128 2→2 proofs 5.68 s sequential, 0.78 s parallel, shared host, spec/README.md D365), so the transfer dominates.

## 2. Blocks larger than one frame

**Sizes** (**computed**): nominal weight of a 211-byte 2→2 transaction = 16 × 211 + ⌈540 672 / 4⌉ = 3 376 + 135 168 = 138 544 units (`nominal_weight`, crates/kd-consensus/src/weight.rs:124; `perm_mult` 16, `witness_discount` 4, params.rs:255-256; test weight.rs:164-175, D392). With Z = `full_reward_zone` = 4 000 000 (params.rs:257) that is 28 transactions per Z (D385: 23; 285-query proofs: 13). Block cap: Z during slow start (10 080 blocks), afterwards 2·M_S (weight.rs:65-71), with M_S ≤ 10·M_L (`short_term_cap`, weight.rs:60-62) and the absolute bound 2·10·M_L (`max_block_weight_bound`, weight.rs:75-77). So at the floor M_S = Z a block holds ≤ 57 transactions ≈ 30.8 MB of witnesses (57 × 540 672 B): about one frame (32 MiB), the size the one-frame design assumed (`MAX_BLOCK_BYTES = MAX_FRAME_LEN`, now only the unit of the partial-block budgets, crates/kd-node/src/net/relay.rs:29-30). Monero's mean of 41 transactions (1.42·Z, ~20.0 MB) fits a block at the floor (285-query proofs: needed M_S ≥ 1.5·Z); its max 173 (5.99·Z, ~84 MB) needs M_S ≥ 3.0·Z, within 10·M_L since M_L ≥ Z (weight.rs:37-40).

**How a block above 32 MiB travels.** No message ever has to carry the whole block:
- `BlockData` = header + *permanent* body (coinbase, transactions without witnesses, epoch proofs; message.rs:627): 173 × ~211-427 B ≈ 37-74 KB (**computed**) plus epoch proofs.
- Witnesses come in pages: `GetWitness{start}` → `Witness` with as many consecutive witnesses as fit into `REPLY_BUDGET` = 32 MiB − 1 KiB (crates/kd-node/src/net/peer.rs:107, `page_witnesses` peer.rs:1355); `GetBlockTxs` → `BlockTxs` is cut the same way (peer.rs:1343) and the receiver asks again for the rest (manager.rs:4103-4115). 84 MB = 3 pages (**computed**, 84.4 / 33.6), each a round trip.
- A full download first takes the witnesses it already holds (mempool, main chain) by txid and fetches only the missing ones (crates/kd-node/src/net/sync.rs:6-11, `Download::prefill` sync.rs:1039).
So the full-download path carries any valid block; nothing in it is tied to 2·Z.

**Limits that apply** (all reference values, not consensus):

| limit | value | where | effect on a large block |
|---|---|---|---|
| frame | 32 MiB, 30 s grace + ≥ 64 KiB/s | framing.rs:56; net/mod.rs:874-877 (D181) | a 32 MiB page may take 30 + 512 s; at 1 MB/s it needs ~34 s — fine (since D380 pages travel only on clearnet-zone connections, through Tor exits only for `--tor-only`) |
| partial compact blocks | 64 MiB per peer, 256 MiB total | relay.rs:31-35, enforced relay.rs:464-484 | since D364 counts only what the peer makes the node store (coinbase, epoch proofs, per-short-id overhead, `BlockTxs` transactions; relay.rs:195-207); matched pool transactions are references. A block whose missing part alone could exceed 64 MiB — `missing × (MAX_TX_LEN + max WITNESS_MAX)` = missing × (2 667 + 653 312) B, i.e. > 102 missing transactions — is fetched in full at once (`missing_bound`, relay.rs:177-182, 277-281; manager.rs:3986) |
| blocks in progress | 512 MiB reserved as Σ WITNESS_MAX | sync.rs:61, 847-850 | ~5.7 blocks of 173 tx in parallel (173 × 540 672 B = 93.5 MB each); one block of any size if nothing else is reserved |
| in progress per peer / total | 16 / 128 | sync.rs:57-59 | none |
| inbound / outbound bytes per peer | 64 MiB / 64 MiB, totals 512 MiB | peer.rs:79-87 | a page waits for budget; no failure |
| request rates | `GetWitness` 64/s, `GetBlockTxs` 16/s | message.rs:416-417 | none at these sizes |
| node lock during connect | unseen proofs verified in parallel (D365) | preverify.rs:1-28; state.rs:1115-1124 | 173 unseen tx: 7.6 s sequential, ~1.0 s on 8 cores with the node locked (**computed**, ⌈173 / 8⌉ × 0.0438 s) |

**Verdict.** Blocks above 2·Z do travel. In the first version a compact block of more than ~55 transactions overflowed the per-peer budget because matched pool transactions were counted (64 MiB / 1.17 MB), and every such announcement silently became `BlockData` + paged witnesses. Fixed by D364: the budget counts only the bytes the peer makes the node store, so a block whose transactions are all in the pools reconstructs as a compact block at any size the consensus allows; only a block with > 102 missing transactions goes to the full download, by rule rather than by accident. The sequential proof loop is fixed by D365 (parallel on all cores). Still untested: a compact block of 173 transactions / ~84 MB on devnet (option E). Nothing found that breaks hard above 2·Z.

## 3. Transaction relay with ~0.49 MB transactions

**Path.** Wallet → node (RPC) → Dandelion++ stem: the full transaction with witness (`StemTx`, message.rs:708) goes to one of `STEM_RELAYS` = 2 stem relays per hop (crates/kd-p2p/src/dandelion.rs:52); each hop verifies the proof before forwarding (mempool path, verifier threads = all cores, net/mod.rs:893). Fluff: `InvTx` (txid, wtxid pairs, ≤ 1000, message.rs:58) to peers → `GetTx` → `Tx` (message.rs:706); fluff delay mean 5 s (spec 06 §6.3, D181); embargo 30 s + 0..30 s jitter, after which a node fluffs a stem transaction it is still holding (dandelion.rs:75-76) — except a `--tx-proxy-only` node's own transaction, which is re-stemmed to another Tor-zone relay (D380, spec 06 §6.3). Since D380 a Tor-zone connection carries only `StemTx` (and handshake, keep-alive, address gossip); fluff runs on clearnet only.

**Cost per hop** (**computed** from 0.488 MB, 43.8 ms verify):

| link | transfer 0.49 MB | verify | per hop |
|---|---|---|---|
| clearnet 100 Mbit/s | 0.04 s | 0.04 s | ~0.1 s + RTT |
| clearnet 20 Mbit/s | 0.20 s | 0.04 s | ~0.25 s + RTT |
| one Tor circuit 0.75-1.37 MB/s (**measured**, exit circuits) | 0.36-0.65 s | 0.04 s | ~0.4-0.7 s + Tor RTT (onion-service circuits not measured; **assumed** no faster) |

A stem of ~10 hops (**assumed**, Dandelion++ fluff probability 0.1) therefore takes ~2-4 s on clearnet and ~5-10 s on Tor (since D380 only stem hops run over Tor); fluff then spreads on clearnet in ~log₈(nodes) hops plus the 5 s mean delays. A transaction is everywhere well inside one 120-s block (**computed**), so at block time the mempools are warm and the compact path of §1 applies.

**Bandwidth at 0.35 tx/s** (**computed**): each node downloads each transaction once: 0.35 × 0.488 MB = 0.171 MB/s ≈ 1.4 Mbit/s, ~14.7 GB/day (× 86 400 s; D385 ~18 GB/day at 0.597 MB, 285-query proofs ~33 GB/day at 1.1 MB). Upload is on average the same per node (every download is someone's upload); a node with many inbound peers (default up to 64 inbound + 16 onion inbound, 8 clearnet + 2 onion outbound; net/mod.rs:865-868) serves more — a public node answering half of 20 peers' requests uploads ~1.7 MB/s ≈ 14 Mbit/s (**computed**, 10 × 0.171 MB/s; the share is **assumed**). Inventory overhead is negligible: 96 B per pair × peers. Verification: 0.35 × 0.0438 = 0.015 core (**computed**). Blocks add nothing (compact) except when transactions are missed.

**Capacities** (211-byte 2→2, 138 544 units and ≤ 487 735 witness bytes each, **computed**; pools since D366):

| pool / budget | value | where | in transactions |
|---|---|---|---|
| mempool | clamp(20·M_L, 20·Z, ceiling); ceiling `--mempool-max-weight`, default 80·Z = 320 M units | crates/kd-node/src/node.rs:233-238, `resize_pools` node.rs:1261-1280 | 577 at the floor (3.3 blocks of 173 tx), 2 309 at the default ceiling (≈ 1.13 GB) |
| stem pool | clamp(4·M_L, 4·Z, ceiling / 5) = 16-64 M units | node.rs:235, 1270 | 115-461 (a stem tx lives ≤ 60 s: ~21 at 0.35 tx/s) |
| verify queue | 32 entries, 128 MiB, 2 per peer | manager.rs:71-75 | ~32 by entries / ~275 by bytes |
| GetTx replies in flight per peer | 64 MiB | peer.rs:110 | ~137 |
| tx requests per peer | 256 (fewer if one reply cannot carry them) | manager.rs:69 | ≤ 256 |

The first version found the mempool fixed at 20·Z (~269 of the 285-query transactions): once blocks grew with the median, it would hold less than two blocks, and every evicted transaction would become a "missing" one in the next compact block. Fixed by D366: both pools follow the long-term median up to the ceiling, recomputed at every tip change (node.rs:1255-1280), and at the floor the mempool alone holds 3.3 Monero-max blocks of the current transactions.

## 4. Network zones today and the owner's proposal

**What exists today** (reference node flags, crates/kd-node/src/config.rs; spec 06 §6.1, §6.3, §6.8):

| feature | exists? | where |
|---|---|---|
| clearnet P2P between nodes | yes, the **default** (`--p2p-bind`; 8 outbound / 64 inbound) | net/mod.rs:865-868 |
| Tor P2P zone (onion peers, own onion service) | yes, opt-in: `--tor-proxy`, `--onion-bind`, `--onion-address`, `--onion-peer`; 2 onion outbound / 16 inbound; since D380 it carries only `StemTx` (plus `Hello`, `Ping`/`Pong`, address gossip) | config.rs:199-200, 218-230; zones D177, spec 06 :170-175; **What the Tor zone carries** spec 06 :177 |
| own transactions only over Tor (monerod `--tx-proxy` model) | yes, opt-in: `--tx-proxy-only`; own transactions go only to Tor-zone stem relays and are re-stemmed, not fluffed, at embargo expiry (D380) | config.rs:241-242; spec 06 §6.3 :53-54 |
| Tor-only node (no clearnet at all) | yes, opt-in: `--tor-only` (implies `--tx-proxy-only`); blocks reach it over clearnet-zone connections through Tor exits | config.rs:247-248; D174, spec 06 :12 |
| onion listener for wallets (JSON-RPC) | yes: `--rpc-onion-bind`, advertised with `--public-rpc` | config.rs:186-187, 256-257; D136 |
| wallet → node over Tor | yes: `kd-wallet-cli --proxy socks5://127.0.0.1:9050` | crates/kd-wallet-cli/src/main.rs:5, 117 |
| plain proxy for clearnet connections | yes: `--proxy <host:port>` (SOCKS5), outbound clearnet-zone connections; refused with `--tor-only` or equal to `--tor-proxy` | config.rs:236-237; D381, spec 06 :190 |
| frame rule that keeps big frames alive over slow links | yes: 30 s grace + 64 KiB/s | spec 06 :162, D181 |

So the owner's model — nodes on clearnet, Tor only between wallet and node — is **already the default topology**; nothing has to be built. What the proposal can still mean:

1. *Recommend* (docs, `devnet.sh`, packaging) clearnet P2P + `--tor-proxy --tx-proxy-only` + `--rpc-onion-bind` as the standard node, as Monero does. No code change.
2. *Make `--tx-proxy-only` the default when `--tor-proxy` is set* (one-line config change + spec 06 §6.3 wording + decision-log entry).
3. *Remove the Tor P2P zone.* Not recommended: it does not speed anything up for clearnet nodes, and it would delete D21/D174/D177 and the only way to run a node that hides its IP. The owner chose a narrower zone instead (decision below): since D380 blocks no longer flow through the Tor zone at all.

**Does Tor slow propagation today?** Only for nodes that choose it, and since D380 only on the stem. A clearnet node with warm mempool forwards a compact block of a few KB (§1); Tor adds ~1-2 s per hop of latency (**assumed** from typical onion RTT, not measured) and 0.75-1.37 MB/s per circuit (**measured**). The expensive case — full download — costs 20.0 MB / 1 MB/s ≈ 20 s through a Tor circuit vs. 1.6 s at 100 Mbit/s (**computed**, 41 × 0.488 MB; D385 25 s / 2.0 s, 285-query proofs 45 s / 3.6 s); only a `--tor-only` node still downloads blocks through Tor (exits). Tor-only miners would see that as stale blocks (§5); relaying nodes on Tor would just be late.

**What a clearnet-only node reveals** (spec 08 §8.4; the zone row is 08-security.md:85):
- its IP address as a krado node (peers, crawlers) — unavoidable on clearnet, as in Monero/Bitcoin;
- the timing at which it first relays a transaction: mitigated by Dandelion++ stem + embargo (dandelion.rs:52, 75-76), not removed; without `--tx-proxy-only` its *own* transactions enter the stem from its IP, so a spy with many peers learns "this IP originated tx X" with Dandelion's probability — `--tx-proxy-only` removes exactly that;
- with a wallet on the same host talking to its own node, nothing more: wallet RPC is local or over the onion RPC listener;
- nothing about amounts or addresses (shielded notes, unchanged by the transport).
Tor itself is not post-quantum (08 §8.3 :63): a harvest-now adversary may later de-anonymise the *origin* of Tor-carried transactions; the clearnet P2P links are X25519MLKEM768 TLS (kd-tls) and are in that sense better protected than Tor circuits, only not anonymous.

**Decision (2026-12-05, D380/D381).** The owner kept the Tor zone but for stem transactions only: a Tor-zone connection carries the handshake, keep-alive, onion-address gossip and `StemTx`; blocks, headers, witnesses, snapshots, history and fluff travel only in the clearnet zone (direct, through the new plain `--proxy`, or through Tor exits for `--tor-only`). A `--tx-proxy-only` node stems its own transactions through onion peers only and, at embargo expiry, re-stems them through another onion peer instead of fluffing. Rules: spec 06 §6.1, §6.3, §6.8 (**What the Tor zone carries**, **Plain proxy**), 08 §8.4, decision log D380/D381.

## 5. Block time

**Bytes do not depend on T.** At 0.35 tx/s (**assumed** Monero load) the network carries 0.21 MB/s whatever the block time (§3); a longer T only makes each block larger:

| T | tx per block (**computed**, 0.35·T) | block bytes (**computed**, ×0.488 MB) | weight / Z (**computed**, ×138 544 / 4 M) |
|---|---|---|---|
| 120 s | 42 | 20 MB | 1.45 |
| 240 s | 84 | 41 MB | 2.91 |
| 300 s | 105 | 51 MB | 3.64 |
| 600 s | 210 | 102 MB | 7.27 (needs M_S ≥ 3.6·Z; within the 10·M_L cap since M_L ≥ Z — with the 285-query proofs it was 15.6, above the cap unless M_L ≥ 0.8·Z) |

**Stale rate** p = 1 − exp(−t/T) for a network-wide delay t (**computed**; 4 hops **assumed**; verify 0.0438 s per unseen proof (quiet box, §1), in parallel since D365 on 8 cores **assumed**: ⌈N / 8⌉ × 0.0438 s per hop):

| case | t at T=120 | p 120 | p 240 | p 300 | p 600 |
|---|---|---|---|---|---|
| (a) compact, all txs known: 4 × 0.5 s (**assumed**) | 2 s | 1.7 % | 0.8 % | 0.7 % | 0.3 % |
| (b) compact, k = 5 missing per hop: 4 × (0.2 s RTT + 2.4 MB/12.5 MB/s + 1 × 0.0438 s) + 2 s | 3.7 s | 3.1 % | 1.6 % | 1.2 % | 0.6 % |
| (c) full download, 20 Mbit/s: 4 × (bytes / 2.5 MB/s + ⌈N / 8⌉ × 0.0438 s) | 34 s | 25 % | 25 % | 25 % | 25 % |
| (d) full download, 100 Mbit/s (12.5 MB/s) | 7.6 s | 6 % | 6 % | 6 % | 6 % |
| (e) full download, one Tor circuit 1 MB/s (**measured** range 0.75-1.37; since D380 only a `--tor-only` node, through exits) | 83 s | 50 % | 50 % | 50 % | 50 % |

In (c)-(e) t grows linearly with T, so the stale rate **does not improve at all** with a longer block time; it improves only where the delay is fixed (a, b), and those are already small at 120 s. This conclusion holds unchanged; the levels fell (first version, 1.1 MB and sequential verification: b 5.7 %, c 54 %, d 25 %, e 82 %; D385, 0.597 MB: b 3.4 %, c 30 %, d 8 %, e 57 %; D392 with the loaded-box verify time 0.0795 s: b 3.2 %, c 25 %, d 7 %, e 50 %; all at T = 120). Raising T therefore does not solve "blocks too big to propagate" — the remedy is that blocks are not downloaded in full: transactions relayed beforehand (§3), mempool large enough to hold them (D366, node.rs:1261-1280), compact relay that does not fall back while the transactions are in the pools (D364, relay.rs:195-207), parallel proof verification on connect (D365). The CPU term of (c) at T = 120 s is 4 × 42 × 0.0438 = 7.4 s sequential and 4 × 6 × 0.0438 = 1.1 s on 8 cores (**computed**), leaving bandwidth (4 × 20.5 MB / 2.5 MB/s = 33 s at 20 Mbit/s).

**Constants tied to the block time** (consensus = relaunch-class change; all need spec 05 + decision-log entry + vectors/refimpl):

| constant | value | where | effect of T 120 → 240 s |
|---|---|---|---|
| `BLOCK_TIME` (ASERT ideal spacing) | 120 s | params.rs:9, asert.rs:22-24 | change the constant; regenerate difficulty vectors |
| `asert_half_life` | 17 280 s (144 blocks) | params.rs mainnet | seconds: keep, becomes 72 blocks — re-decide |
| emission per block | remaining ≫ `EMISSION_SPEED_FACTOR` 19 | params.rs:15, reward.rs:9-10 | 19 → 18 to keep the curve in time (Monero did the same at its 2-min switch) |
| `TAIL_REWARD` | 600 000 000 000 atomic units per block | params.rs:17 | ×2 to keep tail per year |
| `COINBASE_MATURITY` | 60 blocks (2 h) | params.rs:23, cbq.rs:23 | 30 to keep 2 h, or keep 4 h; cbq tree depth fixed by asserts |
| `anchor_window` | 100 blocks (3.3 h) | params.rs:248; must satisfy anchor_window + epoch_len ≤ REC_SLOTS 1024 (params.rs:33, 215) | keep blocks (6.7 h) or halve |
| `epoch_len` | 720 blocks (24 h) | params.rs:249, econ.rs:123 | 360 to keep 24 h; epoch proof cost per tx ×2 (fewer tx per epoch); VK_C/keys depend on geometry |
| `epoch_min_depth`, `prune_depth` | 60 / 1 440 blocks | params.rs mainnet | halve to keep hours |
| `slow_start` | 10 080 blocks (14 d) | params.rs:246 | 5 040 |
| `full_reward_zone` Z | 4 000 000 per block | params.rs:257 | ×2 to keep capacity per second; fee ×? (D352) |
| `SHORT_TERM_WINDOW` / `LONG_TERM_WINDOW` | 100 / 100 000 blocks | params.rs:78-80 | halve to keep hours/days |
| `MTP_WINDOW`, `ftl` | 11 blocks, 900 s | params.rs:76, mainnet | MTP spans 44 min instead of 22; ftl in seconds: keep |
| Dandelion embargo / fluff delay | 30 s + 0..30 s / mean 5 s | dandelion.rs:75-76, spec 06 §6.3 | seconds: keep |
| wallet `ANCHOR_CONFIRMATIONS` | 10 blocks | crates/kd-wallet/src/lib.rs:71 | 5 to keep 20 min |
| `REPLACE_INTERVAL` | 600 s | crates/kd-node/src/mempool.rs:17 | seconds: keep |

Size (**assumed** from the D337-D352 pq128 waves): one consensus wave — ~15 constants, spec 05/06/07, refimpl, all vectors, new epoch keys if `epoch_len` changes (keygen time and memory: docs/benchmarks/epoch-q128.md).

## What to change for each option

| option | consensus? | code | spec / decisions | effect on propagation | cost |
|---|---|---|---|---|---|
| A. Keep T = 120 s, fix relay (recommended) | no | done: (1) partial-block budget counts only what the peer makes the node store (D364, relay.rs:29-35, 195-207, manager.rs:3986); (2) parallel verification of unseen block proofs (D365, node/preverify.rs, node.rs:2416-2450); (3) pool capacities follow M_L up to `--mempool-max-weight` (D366, node.rs:233-238, 1255-1280); open: (4) test: compact relay of a 173-tx / ~84 MB block on devnet | spec 06 §6.3/§6.4/§6.8, D364-D366 | keeps the compact path (a)/(b) of §5 at Monero load: stale ~2-3 % (**computed**) | node-only, no relaunch; (4) open |
| B. Owner's zones (clearnet P2P, Tor wallet↔node) | no | none — already the default; optionally `--tx-proxy-only` on by default with `--tor-proxy` (config.rs:241-242) | spec 06 §6.3 wording + D-id; docs: recommended node setup | clearnet nodes relay on clearnet; since D380 blocks never use Tor-zone links; Tor-only *miners* should be discouraged (case e of §5) | trivial |
| C. Remove the Tor P2P zone | no | delete `--onion-*`, `--tor-only`, zone tables (config.rs:199-248, net/) | revert D21, D174, D177, D380; spec 06 §6.1, §6.8; 08 §8.4 rows | none for clearnet nodes | loses IP-hiding nodes; not chosen (D380 narrows the zone instead) |
| D. T = 240 / 300 / 600 s | yes, relaunch-class | ~15 constants (§5 table), asert/reward/cbq vectors, epoch geometry + keys if `epoch_len` changes | spec 05, 06, 07; refimpl; new D-ids | helps only fixed delays (a, b); full downloads (c-e) stay at the same stale rate; blocks 2-5× larger (41-102 MB) | one consensus wave + epoch keygen (docs/benchmarks/epoch-q128.md) |
| E. A + measure | no | devnet with 20/100 Mbit/s shaping and one Tor hop; measure t for cases a-e | docs/benchmarks | replaces the **assumed** hop times here with measured ones | days |
