# kradod P2P layer audit: robustness, DoS, eclipse/Sybil, privacy

Internal technical review, not an external audit. Cited external sources retain their own attribution.

- Scope: `crates/kd-p2p/src/{framing,message,handshake,transport,onion,dandelion,snapshot}.rs`,
  `crates/kd-node/src/net/{mod,manager,peer,relay,addrbook,ban,prefill,stats,pubnodes,util}.rs`,
  `crates/kd-node/src/seeds.rs`, `config.rs` (network options), and the parts of `rpc.rs`/`main.rs`
  that expose network state.
- Commit: `main` historical-commit-022, read-only, in a separate worktree. Nothing was built or run.
- Sources of truth: spec/06-network.md (6.1–6.8), spec/README.md D42/D55/D136–D140/D143/D162/D174,
  spec/08-security.md. Prior QA: docs/qa-network.md (N1–N20), docs/reviews/interim-1.md.
- Severity scale as requested. Confidence: **confirmed** means the exact code path was read end to end.
  **plausible** means the code path is confirmed but the impact depends on runtime numbers or Tor behaviour.

## Summary

| # | Sev | Title | Confidence |
|---|---|---|---|
| C1 | critical | One P2P TLS certificate for the clearnet and the onion listener links a node's onion service to its IP | confirmed |
| C2 | critical | Shared tables gossiped across networks (`PublicNodes` unfiltered, Tor-learned IPs served on clearnet): a marker links onion and IP identities | confirmed |
| H1 | high | `get_net_stats` is served on public/onion RPC listeners: per-peer addresses, onion circuits and byte counters link identities and expose the stem relays | confirmed |
| H2 | high | `GetTx` serves any mempool tx to anyone immediately, so a probe finds the first holder and defeats `--tx-proxy-only` | confirmed (attack plausible) |
| H3 | high | An invalid proof, invalid epoch proof or invalid header PoW goes unbanned if the peer disconnects before verification finishes: free saturation of the verification semaphore | confirmed |
| H4 | high | Onion inbound slots (16): no eviction and circuit ids off by default, so one Tor client holds all of them indefinitely | confirmed |
| H5 | high | Hard 24 h /32 bans hit Tor exits: an attacker bans every exit on every clearnet node, which locks Tor-only nodes out | confirmed |
| H6 | high | The 4 snapshot-serving slots can be held forever by one cheap request per 59 s, blocking snapshot sync network-wide | confirmed |
| H7 | high | `GetWitness`/`GetBlockTxs` decode a whole block's witnesses under the node lock even for empty replies | confirmed (cost scales with block fullness) |
| H8 | high | Eclipse of Tor-only / Tor-slot peers: deterministic outbound order, onion (even unverified claims) always first, 128-entry IP space over Tor, no persistence or anchors | confirmed mechanics, eclipse plausible |
| M1 | medium | Own transactions over Tor reach a relay on a connection that carries the node's stable onion address and, most epochs, only own txs | confirmed |
| M2 | medium | Tx relay censorship: the 4 alternate announcers are first-come, and unanswered `GetTx` costs nothing | confirmed |
| M3 | medium | Epoch-proof requests have no per-peer cap: one peer fills all 50 000 entries with fake invs | confirmed |
| M4 | medium | Frames being read and decoded are outside the incoming budget: about 64 MiB per peer, about 6 GiB at full slots | confirmed |
| M5 | medium | No SOCKS stream isolation: all Tor connections share circuits and exits | confirmed code, Tor behaviour plausible |
| M6 | medium | A 30 s ping timeout behind 32 MiB frames / a 64 MiB queue disconnects honest slow (Tor) peers, and 30 s request timeouts penalise them | plausible |
| L1–L8, Q1–Q3 | low/quality | see below | |

Counts: critical 2, high 8, medium 6, low 8, quality 3.

---

## C1 — One TLS certificate on the clearnet and onion listeners (critical, confirmed)

- **Where.** `crates/kd-p2p/src/transport.rs:514-546`: `server_config()` calls
  `ephemeral_certificate()` once, from `Transport::with_config` (`:567-578`). The same
  `Arc<ServerConfig>` is cloned into every listener (`bind_mode`, `:600-618`).
  `crates/kd-node/src/net/mod.rs:1020-1033`: one `Transport` binds both `cfg.listen` (clearnet) and
  `cfg.onion_listen` (onion service).
- **Problem.** The node presents the same self-signed ECDSA P-256 certificate (same public key) on
  every inbound connection, clearnet and onion alike, for the whole process lifetime.
- **Attack.**
  1. Connect to `X.onion` and record the server certificate's SPKI. This takes one TLS handshake.
  2. TLS-handshake every reachable clearnet krado node (IPs come from `GetPeers`).
  3. The node whose certificate matches hosts `X.onion`. The node also stays trackable across IP
     changes while the process runs.
  Cost: one handshake per node. Detection is certain.
- **Spec.** D42 and 6.8 "Onion addresses" ("keep a node's onion and clearnet identities apart").
  6.11/D159 already requires separate RPC keys for exactly this reason ("one key on both would link
  the node's onion service to its IP address"). The P2P certificate has the same property and was
  missed.
- **Fix direction.** Use a separate server certificate per listener, or better, per connection (a
  fresh key per accept; P-256 keygen is cheap). Check the same pattern in kd-agg-net and kd-p2pool,
  which reuse this transport profile.

## C2 — Shared tables are served across networks: marker injection links onion and IP (critical, confirmed; spec-level)

There are two independent paths.

**(a) Public RPC endpoint table.**
- `on_rpc_endpoint` (`manager.rs:1632-1658`) accepts an `RpcEndpoint` from any peer that set
  `PUBLIC_RPC`, inbound peers included. An onion endpoint is accepted on a Tor connection (an
  inbound connection through our own onion service counts).
- `on_get_peers` (`manager.rs:1605-1612`) answers every `GetPeers`, from inbound peers too, with
  `PublicNodes` built from `public_sample(MAX_PUBLIC_NODES, |_| true)`. That sample does **not**
  filter by the connection's network. It excludes only our own endpoint and current outbound
  peers, never inbound-sourced entries.
- **Attack.**
  1. Connect to `X.onion` with `PUBLIC_RPC` set and send `RpcEndpoint(fake.onion:1, fp=random)`.
     This is a unique marker, kept 24 h (`pubnodes.rs:107-129`).
  2. Connect over clearnet to candidate nodes and send `GetPeers`. Reconnect a few times, since
     each reply samples 250 of at most 1024 entries.
  3. The node that returns the marker is `X.onion`. The marker spreads only when a third node
     newly connects outbound to the victim and pulls `GetPeers`, so for minutes it is unique.
- The reverse direction also works. Inject the attacker's own IP endpoint over clearnet with a
  unique `fp` (keys are (endpoint, fp) pairs, D162), then read it back through the onion
  service's `PublicNodes`.
- `get_public_nodes` on a clearnet RPC also returns onion entries ("onion always", spec 6.8), so
  onion-injected markers are visible to clearnet RPC clients too.

**(b) Address book.**
- IP addresses learned over Tor connections (`on_peers`, `manager.rs:1512-1549`, source group
  `[0x10]`) go into the same book. That book serves clearnet `GetPeers` replies
  (`on_get_peers`, `ips = reply.is_empty() || !accepts_clearnet()`, `:1576`). On a clearnet
  connection `reply` is empty, so Tor-learned IPs are listed.
- An attacker that becomes one of the victim's Tor outbound peers (easy, see H8) replies with
  unique routable IPs. It then harvests the victim's clearnet `GetPeers` replies for them
  (Biryukov-style addrman fingerprinting).

- **Spec.** 6.8 "Gossip" samples "among those it holds" with no network filter. D140 separates
  only what one reply names, not the shared state. So this is a spec gap, not only a code bug.
- **Fix direction.**
  - Filter gossip by the connection's network: onion endpoints only over Tor-end-to-end
    connections, IP endpoints only over clearnet.
  - Keep separate tables (address book and endpoint table) per network identity for nodes that
    run both. A cheaper option: never serve, over network B, entries that came in over network A.
- After C1 is fixed, this becomes the main linking vector.

## H1 — `get_net_stats` on public and onion RPC listeners (high, confirmed; overlaps RPC audit)

- **Where.**
  - `rpc.rs:603-610` registers `get_net_stats` unconditionally.
  - `main.rs:360-385` serves the same module and events on the public clearnet bind and on
    `serve_onion`.
  - `stats.rs:360-388` returns per peer `addr` (`Remote::Direct` IP:port, `Socks5{..}` with
    the onion host, `"onion service, circuit N"`), `direction`, `kind`, `uptime`, `bytes_in` and
    `bytes_out`.
- **Attack 1 (link the identities).** A light-wallet server with an IP `--public-rpc` and an
  onion P2P service:
  1. The attacker connects to `X.onion` (P2P) and sends a distinctive number of bytes (e.g. k
     `Ping`s).
  2. It polls the clearnet public RPCs' `get_net_stats`.
  3. The node listing an inbound `onion service` connection with matching uptime and bytes is
     `X.onion`.
- **Attack 2 (the other direction).** Over the onion RPC, the attacker sees the node's clearnet
  outbound peers' IPs. It runs a few listening clearnet nodes and checks which inbound IP connects
  to a node listed there.
- **Attack 3 (Dandelion).** Per-peer `bytes_out` jumps of about one proof size (60–260 KB) to an
  outbound peer reveal the stem relays and when an own transaction was sent. The spec hid only
  the per-type counters (6.8 last paragraph), but the byte totals leak the same information.
- **Fix direction.** Make `get_net_stats` (and any peer listing) loopback-only, i.e. not
  registered on public or onion listeners. Drop per-peer byte counters, or coarsen them.

## H2 — `GetTx` answers any mempool transaction immediately (high, confirmed; attack plausible)

- **Where.** `peer.rs:665-690`: `GetTx` returns every requested wtxid found by
  `mempool().get_by_wtxid`. There is no check that the tx was announced to this peer, and no
  delay. Bitcoin Core serves a tx only if it was announced to that peer or is older than 2 min.
- **Attack against `--tx-proxy-only`.**
  1. The originator O's own tx goes on the stem over Tor to a relay R. R can be the attacker,
     see H8/M1: Tor slots prefer onion addresses.
  2. R black-holes it. After 30–60 s O's embargo expires: O promotes it to its mempool and
     announces it over Tor only (`fluff`, `manager.rs:3183-3204`).
  3. Meanwhile the attacker polls `GetTx(wtxid)` over clearnet connections to every reachable
     node (up to 1000 ids/s allowed per connection).
  4. For the next ~1–2 s, the only clearnet node that answers is O. Its Tor peers still need a
     `GetTx` round trip over Tor plus verification before anyone else holds it. That reveals
     O's IP.
- **Spec.** 6.3 "such a node never announces its own transactions over clearnet". The node does
  not announce them, but it answers for them. The same probe identifies whichever node fluffed
  first in general.
- **Fix direction.** Serve `GetTx` only for wtxids announced to that peer (or announced by it),
  or for txs in the mempool longer than a delay. Keep own txs of a `tx_proxy_only` node
  unservable over clearnet until seen from a clearnet peer.

## H3 — Bans evaded by disconnecting before the verification result (high, confirmed)

- **Where.**
  - `start_verify` (`manager.rs:3076-3108`) and `on_epoch_proof` (`:3366-3397`) spawn the
    verification.
  - `remove_peer` (`:851-885`) drops only the queued items, not the ≤2 in flight.
  - When `TxChecked`/`EpochChecked` arrives, `misbehave()` (`:785-791`) returns early if
    `self.peers.get_mut(&peer)` is `None`. Nothing is banned: the ban key lived in the removed
    `Peer`.
  - The same holds for `HeadersChecked` (header PoW) and the snapshot checks that report back
    asynchronously.
- **Attack.**
  1. Build one valid tx from the attacker's own notes, never broadcast.
  2. Send variants of it (different fee, so a different wtxid and no `rejects` hit, and the
     cheap checks pass) as `StemTx` from an inbound connection, then close it at once.
  3. Each variant costs the node one full proof verification, which fails at the end.
  Cost per verification: one TCP+TLS handshake and one tx upload (~100–300 KB). Up to 4
  connections per IP or 2 per Tor circuit can pipeline this. Nothing is ever banned, so a few
  hosts keep the global semaphore (one permit per CPU) busy. Honest tx and epoch-proof
  verification, and header PoW checks (`check_pow` uses the same semaphore), starve.
- **Spec.** 6.3 "A peer that sends an invalid proof is disconnected and banned". 6.8 Misbehaviour.
- **Fix direction.** Keep the `BanKey` with the verification task (or keep a tombstone of recently
  closed peers) and ban by key. Also skip verifications of peers that already disconnected.

## H4 — Onion inbound slots can be held by one client (high, confirmed)

- **Where.** `on_accepted` (`manager.rs:1118-1144`): onion connections beyond
  `max_onion_inbound = 16` are refused. There is no eviction (`eviction_candidate` excludes
  `anon_inbound`, `:1087-1092`). `--onion-circuit-id` defaults to `false` (`config.rs:168`),
  and then there is no per-client limit at all.
- **Attack.** One Tor client opens 16 streams to `X.onion`, completes TLS and `Hello`, and
  answers `Ping`s. All onion inbound slots are held indefinitely. With circuit ids, 8 circuits
  are enough (2 per circuit), below Tor PoW-defence thresholds. Repeat for every onion node.
  - Tor-only nodes (D174) then cannot connect inbound to any onion service. Their remaining path
    is clearnet via exits, see H5.
  - New nodes cannot verify or use onion addresses, so feelers fail and onion gossip dies.
- **Spec.** 6.8 Connections allows "at most 16" and specifies eviction only for clearnet. This is a
  design gap.
- **Fix direction.** Use eviction for onion inbound too (protect useful and old peers; evict the
  youngest of the circuit with most connections). Consider making circuit ids the default or
  mandatory with `--onion-address`.

## H5 — 24 h address bans hit Tor exits, locking Tor-only nodes out of clearnet (high, confirmed)

- **Where.** `ban_key_of` (`manager.rs:704-714`) uses the /32 of the remote IP for direct inbound
  connections. Any malformed frame costs 100 points (`peer.rs:503-515`) and bans the address for
  24 h (`misbehave`). Inbound connections from a Tor exit are indistinguishable from any other IP.
- **Attack.**
  1. Through each of the ~1–2 k Tor exits, connect once to each clearnet node and send one
     malformed frame.
  2. Every exit is banned on every node for 24 h.
  3. Repeat daily. Cost: a few thousand connections per target node per day.
- **Effect.**
  - Tor-only nodes reach clearnet peers only through exits (6.1, D174). Combined with H4, they
    can reach no honest peer and connect only to attacker onions.
  - `tx_proxy_only` nodes lose their Tor slots towards clearnet peers too, so own txs are held.
- **Spec.** 6.8 Misbehaviour (/32 bans), D174.
- **Fix direction.** Prefer discouragement over hard bans: the address is refused only while
  slots are scarce, and its connections are evicted first. Alternatively, never hard-ban for
  cheap-to-produce faults (malformed frames) and only disconnect.

## H6 — Snapshot serving slots held indefinitely (high, confirmed)

- **Where.** `peer.rs:731-761` calls `snapshot_slot(ctx)` *before* looking at the request, for
  `GetSnapshotManifest` and `GetSnapshotChunk` alike. `ServeSlots::try_serve`
  (`kd-p2p/src/snapshot.rs:1093-1107`) keeps a peer's slot while it asks at least every 60 s
  (`SNAPSHOT_SLOT_IDLE`), with no total cap and no check that the request is useful.
- **Attack.** Four connections per SNAPSHOT node, each sending `GetSnapshotManifest{epoch: 0,
  start: 0}` every 59 s, hold all 4 slots. Every other peer gets empty replies.
  - SNAPSHOT is set on every node by default, so ~4×N idle connections block snapshot sync for
    every new node in the network.
  - The fallback, a genesis sync with witnesses, fails on pruned networks. Only ARCHIVE peers
    could serve it.
  - On clearnet, the attacker's long-lived connections are even protected from eviction as
    "oldest".
- **Spec.** 6.8 Snapshots ("at most 4 peers at once"). The holding semantics are not specified.
- **Fix direction.**
  - Take a slot only for a request that is served non-empty.
  - Release the slot after a bounded serving time or volume (e.g. one manifest plus the chunks of
    one epoch), and rotate.
  - Don't count manifest re-requests as activity.

## H7 — Serving `GetWitness`/`GetBlockTxs` decodes the whole block under the node lock (high, confirmed; cost scales with block fullness)

- **Where.** `peer.rs:548-574` `cached_block()` runs, inside `with_node` (std `Mutex` held,
  `util.rs:16-30`), `block_data` plus `block_witnesses` (`node.rs:1189-1197`). Those read and
  decode **every** witness of the block. This happens before paging, and also when the reply is
  empty:
  - `GetWitness{start: last+1}` returns an empty page;
  - `GetBlockTxs{indexes: []}` is a valid `n = 0`.
  The shared cache holds only 8 blocks (`CACHE_BLOCKS`).
- **Attack.** Request witnesses of ≥ 9 distinct stored blocks round-robin at the allowed rates
  (64 `GetWitness`/s and 16 `GetBlockTxs`/s per connection). The replies are a few bytes, so the
  out-budget check never triggers.
  - A block at baseline capacity is ~60 × 260 KB ≈ 15 MB of witnesses: ~1 GB/s of storage read
    and decode under the node lock per connection.
  - Two or three connections monopolise the lock, which stalls block validation, the manager's
    `with_node` calls and the RPC.
  - At launch (near-empty blocks) the cost is small. It grows with usage.
- **Spec.** 6.8 Queues/request rates bound counts, not work. `prefill.rs` already fixed the same
  amplification on the download side ("decoding only the needed ones").
- **Fix direction.**
  - Serve with `block_witnesses_at` (decode only the page or indexes) outside the lock: read the
    bytes under the lock, decode after releasing it.
  - Reject `start ≥ n_txs` and empty index lists before reading.
  - Count work (bytes decoded) against the token bucket.

## H8 — Eclipse of Tor-only nodes and of the Tor slots (high, confirmed mechanics; eclipse plausible)

Several properties combine.

1. **Deterministic, non-random outbound selection.** `candidates()` (`manager.rs:1810-1830`)
   iterates the book: persistent `HashMap`, then buckets 0..255 in order. A stable sort by
   `(!persistent, !onion)` follows, then `truncate`. The node always dials the first eligible
   entries in bucket order, not a uniform sample. There is no new/tried distinction, and
   verified addresses get no preference.
2. **Onion addresses always first in Tor slots, including unverified inbound claims.** For
   `Via::Tor`, every onion entry (`learn_hello_onion` adds up to 64 inbound `Hello` claims,
   `:1403-1427`) sorts before IP-via-exit entries. A Tor-only node gives all
   `max(max_tor_outbound, max_outbound) = 8` slots to onion entries as long as enough exist
   (`connect_more`, `:1710-1720`). Onion identities are free: one Tor process hosts hundreds.
3. **Small IP space over Tor.** Every IP learned over a Tor connection gets source group `[0x10]`
   (`:1524-1527`). For a Tor-only node, *all* learned IPs therefore share one source group and fit
   in ≤ 8 buckets × 16 = 128 entries. Full buckets refuse newcomers unless an entry failed
   (`addrbook.rs:256-269`), so whoever fills them first keeps them.
4. **No persistence.** `AddrBook::new(random_u64())` and `BanList::default()` start empty
   (`manager.rs:394, 406`). There is no peers.dat and no anchor connections. Every restart
   bootstraps again from seeds and the first peers' `GetPeers`, which is the moment an attacker
   floods.
- **Attack.**
  1. Run ~100 onion services that answer `Hello` and announce them: inbound claims to target
     onion nodes, plus `Peers` replies once dialled. The feelers of other nodes verify them, so
     honest nodes relay them further.
  2. A Tor-only node's onion-first, bucket-order selection then lands its 8 slots on attacker
     onions with high probability. This is most likely after a restart, and on a young network
     with few honest onion nodes.
  3. With H4/H5, honest alternatives are unreachable anyway.
  - For a non-Tor-only `tx_proxy_only` node, the 2 Tor slots carry all own transactions (M1),
    so capturing them is the precondition for H2.
- **Spec.** 6.8 Addresses/Onion addresses (selection is not specified). D174.
- **Fix direction.**
  - Select uniformly at random among eligible entries, with a tried/verified preference.
  - Reserve some Tor slots for IP-via-exit peers, or cap the onion share.
  - Never dial unverified inbound claims for full outbound slots (feelers only).
  - Persist the book and 2 anchors.
  - Give each Tor peer its own source group (e.g. per onion host / exit), not one shared `[0x10]`.

## M1 — Own transactions over Tor are linkable to a stable onion pseudonym and distinguishable as own (medium, confirmed)

- **Where.**
  - `route_own` (`manager.rs:3255-3296`) uses `own_dandelion` over `outbound(true)` (Tor peers)
    with `relay_for(None, None)`: one fixed relay per epoch.
  - On onion-path connections our `Hello` carries `cfg.onion_address` (`hello()`, `:625-643`;
    `onion_path` set for outbound dials to onion addresses, `:1221-1224`).
  - Relayed stem txs use the separate `self.dandelion` over *all* outbound peers.
- **Effect.**
  - In most epochs the own-tx relay R is not a relay of `self.dandelion`. With 8 clearnet + 2 Tor
    outbound peers, it is one in ~20 % of epochs, and never in diffuser epochs. So every `StemTx`
    R receives on that connection is an own tx of the sender. This is stronger than D++, where a
    relay cannot tell own txs from relayed ones.
  - If R is an onion peer, it also received the sender's stable `.onion` address in `Hello`. All
    the user's transactions are linked to one pseudonym across restarts, and C1/C2/H1 map that
    pseudonym to an IP.
  - `--tx-proxy-only` is meant to work like `monerod --tx-proxy`, which uses identity-less
    connections.
- **Spec.** 6.3 (Tor-only own txs, D43), D140 (own onion address on every Tor end-to-end connection).
- **Fix direction.**
  - Don't send the own onion address on connections used as own-tx relays. Alternatively, use
    dedicated short-lived identity-less Tor connections for own txs.
  - Route relayed stem txs from Tor inbound peers through the same own relay(s), so the
    connection is not own-only.

## M2 — Tx relay censorship by monopolising the alternates (medium, confirmed)

- **Where.** `on_inv_tx` (`manager.rs:2938-2950`): only the first `MAX_TX_ALTERNATES = 4`
  announcers are remembered, first come. Later (honest) announcers are dropped, and peers never
  re-announce (`known_txs`). An unanswered `GetTx` costs 0 points (only `expired_requests` is
  recorded).
- **Attack.** Five attacker connections (two IPs, or three Tor circuits) announce each new
  wtxid first. That is easy for a well-connected spy that sees the fluff wave early. The victim
  asks attacker 1, waits 30 s, then attackers 2–5, and the tx is never fetched. Against a
  miner, txs are censored from its templates. When the attacker wins only some slots, each still
  delays the tx by 30 s.
- **Spec.** 6.8 (request bounds). The N4 fix (`docs/qa-network.md`) is incomplete.
- **Fix direction.**
  - Remember all announcers (bounded per peer, not per tx).
  - Prefer outbound announcers, or delay requests to inbound announcers by ~2 s (Bitcoin Core).
  - Penalise repeated non-answers lightly.

## M3 — Epoch-proof request table can be filled by one peer (medium, confirmed)

- **Where.** `on_inv_epoch` (`manager.rs:3334-3364`). Every `(epoch, id)` with no pending proof
  for that epoch and not yet proven is requested. Only the global `MAX_REQUESTS = 50 000` bounds
  the table; there is no per-peer cap. Future epochs (any `u64`) qualify. An unanswered request
  is not penalised, and entries live 30 s.
- **Attack.** About 3 125 `InvEpochProof` messages of 16 fake invs (~2 MB per 30 s) keep the table
  full. Honest epoch-proof announcements are then never requested, so epoch claims stop reaching
  that node, a miner for instance, by relay.
- **Spec.** 6.3 (pending proof accepted only if `E` unclaimed and `last(E)` connected); 6.8 caps
  only `GetTx` per peer.
- **Fix direction.**
  - Add a per-peer cap (e.g. 16 outstanding).
  - Ignore invs for epochs whose `last(E)` the node has not connected, or that are already
    claimed (a cheap check before the request).

## M4 — Frames being received are outside the incoming budget (medium, confirmed)

- **Where.**
  - `peer.rs:496-520` reads a whole frame (up to 32 MiB for `BlockData`, `Witness`,
    `CompactBlock` and `BlockTxs`; 16.7 MB for `Tx`/`StemTx`).
  - It decodes it, which builds a second copy of comparable size, and only then acquires the
    per-peer and global permits (`:779-801`).
  - Unsolicited bulk messages are only penalised (5 points) after this.
- **Impact.** About 64 MiB transient and 32 MiB waiting per peer, outside the 512 MiB total. With
  ~90 connections (64 clearnet, 16 onion, outbound) that is about 6 GiB. The attacker must upload
  about half of that, which takes a few cloud hosts. An OOM on typical 4–8 GB nodes is plausible.
- **Spec.** 6.8 "Received messages ... 512 MiB in total". The frame in flight is not covered.
- **Fix direction.**
  - Acquire budget for the declared length after the type byte, before reading the payload. The
    frame reader already classifies by the type byte.
  - Drop unsolicited bulk types (`BlockData`/`Witness`/`BlockTxs` without an outstanding request)
    before reading their body.

## M5 — No Tor stream isolation for P2P connections (medium; code confirmed, Tor behaviour per its default isolation flags)

- **Where.** `dial()` (`manager.rs:531-565`) always uses `connect_via_socks5` without credentials.
  `connect_via_socks5_with_auth` exists but is unused.
- **Effect.**
  - Tor's default isolation (`IsolateClientAddr`, `IsolateSOCKSAuth`) does not separate
    destinations, so clearnet-via-exit connections share an exit circuit for up to
    `MaxCircuitDirtiness`.
  - A Tor-only node's ~8 connections appear from one exit IP at once. Peers that compare notes
    can cluster them as one node.
  - The own-tx Tor connection shares a circuit with the node's other Tor traffic.
- **Fix direction.** Random SOCKS credentials per connection (Bitcoin Core `-proxyrandomize`).

## M6 — Fixed 30 s ping and request timeouts vs. 32 MiB frames over Tor (medium, plausible)

- **Where.**
  - `write_loop` (`peer.rs:437-494`) disconnects when a `Pong` is not back within 30 s.
  - The peer's `Pong` is queued FIFO behind up to 64 MiB of replies (`OUT_PEER_BYTES`; witness
    pages up to `REPLY_BUDGET` ≈ 32 MiB).
  - Block, witness and header requests time out after 30 s (`request_timeout`), each costing 10
    points.
  - `frame_timeout` 120 s fails any 32 MiB frame below ~280 KB/s.
- **Effect.** Over Tor (typically 0.3–2 MB/s), syncing large blocks drops honest peers through ping
  timeouts. Repeated timeouts (10 within the decay window) ban them for 24 h. Tor-only nodes are
  hit hardest. Irrelevant while blocks are small, but the bound is reached as blocks fill.
- **Fix direction.**
  - Measure liveness by any received bytes, not only `Pong`, or prioritise `Pong`.
  - Scale request timeouts with the requested bytes.

---

## Low

- **L1 Service bits on clearnet reveal Tor use (low).** `NetConfig::from_config` sets `ONION`
  whenever `tor_proxy` is set (`mod.rs:807-808`), and `hello()` sends it on every connection,
  clearnet included. `ARCHIVE`/`HISTORY` add a few more bits of cross-network fingerprint. The
  spec gives `ONION` no meaning (6.2). Define it, or don't send it on clearnet.
- **L2 Onion `RpcEndpoint`/`PUBLIC_RPC` sent on Tor-exit connections (low).** `spawn_peer` sets
  `kind = Via::Tor.kind() = Tor` for IP targets via exits (`manager.rs:1218-1220`), and
  `advertises_rpc_on(kind)` (`:1299`, `:666-671`) then sends an onion endpoint there. 6.1/D174
  say exit connections "are clearnet connections for the onion-address rules", and 6.8 sends the
  endpoint "like the node's own address in Hello", i.e. on `onion_path` only. The receiving
  clearnet node ignores it, but the onion RPC fingerprint travels to an arbitrary clearnet peer.
- **L3 IPv6 eviction grouping by /64 (low).** `inbound_group` (`manager.rs:526-529`): an attacker
  holding a /48 gets 65 536 eviction groups. In ties the largest-group rule picks arbitrarily, so
  honest unprotected inbound peers get churned out. Bitcoin uses /32 (or the ASN) for eviction
  grouping.
- **L4 Fluff without diffusion delay (low/spec).** `fluff()` (`manager.rs:3183-3204`) sends
  `InvTx(vec![inv])` to every peer at once, one inv per message, with no Poisson trickle. The D++
  analysis assumes diffusion. Timing estimators locate the fluffing node, which is the originator
  after an embargo expiry or black hole.
- **L5 `Hello.best_height` drives resync (low).** A peer that claims a huge height gets
  `GetHeaders` every 5 s while the download queue is empty (`on_tick`, `manager.rs:1036-1070`).
  Each request computes a locator under the node lock. Cheap per peer, but unverified input
  drives it.
- **L6 `in_presync` scan (low, plausible).** `on_headers` (`manager.rs:1964-1974`) does a linear
  `presync` scan per header: 2000 × up to ~5 k entries per batch on the manager task. A full batch
  of already-known headers triggers an immediate new `GetHeaders` (`:1983-1987`), so a peer can
  loop this at its RTT.
- **L7 Own tx lost on a full command queue (low).** `NetHandle::send` uses `try_send`
  (`mod.rs:879-883`). A dropped `OwnTx` leaves the tx in the stem pool, neither held nor
  embargoed, until restart (`resubmit_own_txs`). Use an awaited send for `OwnTx`.
- **L8 N5 residual (low, known).** An identical copy of a held stem tx is fluffed without the
  verification delay (`on_tx_checked`, `Duplicate` → `fluff_stem`, `manager.rs:3157-3166`). A
  peer with a second connection times our `InvTx` to probe stem membership. This is listed as
  open in qa-network N5 and is still open.

## Quality

- **Q1.** `write_frame_to` copies each payload into a new buffer with its prefix (`framing.rs:351-353`),
  doubling memory per 32 MiB frame. Write the prefix and the payload separately.
- **Q2.** `fluff` sends one `InvTx` per tx per peer (64 B payload plus framing and a TLS record each).
  The queue limit of 1024 messages silently drops announcements under bursts (`send()` →
  `try_send`), with no retry.
- **Q3.** The ban list and the address book are not persisted (see H8). Bans are lost on restart, as is
  the "verified" state of onion entries.

---

## Checked and found correct

- **Framing** (`framing.rs`).
  - The length is checked against the hard and configured maximum before any allocation, then
    against the per-type maximum after the type byte (`MessageSizePolicy`; unknown types are
    limited to 1 byte).
  - The payload is allocated in 64 KiB chunks as it arrives and joined once.
  - There are idle, frame and write timeouts; any error poisons the reader or writer.
  - No panics: `PayloadBuffer` arithmetic holds since `head ≤ min(16, len) ≤ chunk`.
- **Message decoding** (`message.rs`, `snapshot.rs`).
  - Every count goes through `read_count` (max plus `n·min_item ≤ remaining`) and
    preallocation is capped at 1024.
  - Exact consumption (`r.finish()`), canonical varints and digests.
  - IPv4-mapped IPv6 and port 0 are rejected; the onion host/port rules match 6.7.
  - `GetBlockTxs` indexes are strictly increasing; `Witness` keeps `start + n ≤ MAX_TXS`;
    `ChainProof` is bound to its epoch; `BlockNotFound` is non-empty.
  - The manifest's queue lists and frontier are bounded; `TooLarge` is rechecked in `decode`.
- **Handshake** (`handshake.rs`).
  - Exact length `53 + address_len`; address validation (`.onion` only, no `.i2p`, port 1–65535,
    no leading zero); a 308-byte max frame; a 20 s timeout.
  - A network-id mismatch is a disconnect without penalty (D134).
  - The address is stripped on non-Tor connections, both sent and received
    (`for_connection(kind)`).
  - The negotiated version is the min of both; `RpcEndpoint`/`PublicNodes` are sent only to
    version ≥ 2.
- **TLS** (`transport.rs`).
  - TLS 1.3 only, `X25519MLKEM768` only, the two 256-bit suites, re-checked after the
    handshake; ALPN `krado/1`.
  - No SNI, no resumption or tickets, no 0-RTT.
  - The ClientHello deadline is 5 s; pending handshakes are limited per IP (4), per /24 or /48
    (8) and per circuit, with random eviction when the global cap (64) is reached.
  - The PROXY header parser is strict (107 bytes, exact grammar, prefix check), and circuit ids
    need a loopback listener.
- **Tor-only (D174).**
  - There is no direct dial path: `connect_more` disables `Via::Direct`, and `start_dial` has a
    guard.
  - Clearnet seeds are reached through exits (`config.rs:460`). No DNS anywhere (no
    `lookup_host`/`ToSocketAddrs`; SOCKS uses remote resolution).
  - A non-loopback listener is refused.
  - `tor_only` implies `tx_proxy_only` (`mod.rs:1004-1015`).
- **D140 onion gossip.**
  - Onion addresses are accepted only on `onion_path` and only with a Tor proxy; the own address
    is dropped.
  - Only addresses verified within 72 h and not failed since are relayed, never current outbound
    peers.
  - A reply that names our own onion address names no IP when we accept clearnet.
  - Feelers are Tor-only, closed after `Hello`, never to connected or dialling addresses.
  - Inbound claims are capped at 64, onion entries at 512, with eviction order
    failed → random unverified → refuse.
- **`Peers`/`PublicNodes`/`RpcEndpoint` solicitation.**
  - `Peers` and `PublicNodes` only after our `GetPeers`, once; `GetPeers` answered once.
  - `RpcEndpoint` once and only with `PUBLIC_RPC`; network-kind match and same-host check for IP
    endpoints.
  - The table bounds are 1024 entries plus 128 for inbound-direct ones, with a 24 h TTL.
- **Dandelion++** (`dandelion.rs`, manager).
  - Per-epoch mode with a 10 % diffuser rate; two relays; deterministic salted mapping of inbound
    peers, never back to the sender.
  - Own txs never fluffed first, held without an embargo when they cannot be sent (N19 fix
    verified).
  - Embargo 30–60 s, capped at 10 000 with earliest-expiry eviction.
  - `StemTx` accepted from inbound peers only; the stem pool is invisible to `GetTx` and to
    InvTx/compact-block matching except towards knowers (D55), with the stem-completion delay
    implemented.
  - Fluffs of own txs of a `tx_proxy_only` node go to Tor peers only.
  - Per-peer stats hide StemTx/InvTx/GetTx/Tx (but see H1 for byte totals).
- **Request serving.**
  - The token buckets match 6.8; a request that would wait more than 2 s is dropped.
  - Requests are not served while the outgoing queue is over budget; messages up to 64 KiB
    always fit, bounded by 1024 messages.
  - `GetTx` is limited to 64 MiB per request.
  - The block cache holds 8 blocks / 128 MiB (but see H7).
- **Incoming budget.** Permits of 64 MiB per peer and 512 MiB in total are held until the manager
  processes the message, and the read loop blocks meanwhile (but see M4 for frames in flight).
- **Tx relay bounds.**
  - 256 outstanding per peer, 50 000 in total; `rejects` and `expired_requests` hold 50 000
    each; `known_txs` 4096 per peer.
  - Verification: 2 per peer, a 32-entry queue, 128 MiB in total, a global semaphore per CPU;
    `WITNESS_MAX` is checked before verification.
  - The `behind()` lag rule (N3) is in place.
  - A late `Tx` after a timeout is accepted without penalty.
- **Clearnet inbound limits.** 64 slots, 4 per IP, 8 per /24 or /64; eviction protects the 4 most
  recently useful and the 4 oldest peers; banned prefixes are refused at accept. Inbound onion
  connections are never keyed by `127.0.0.1` (circuit or connection keys).
- **Concurrency.**
  - The node lock is a std `Mutex` used only inside `spawn_blocking` (`with_node`) and never held
    across an `.await`. Shared caches and slot mutexes are not held across awaits.
  - The manager never awaits a send on its own event channel (all senders are spawned tasks).
  - On disconnect the peer task is aborted and its writer dies with the reader (`AbortOnDrop`);
    the snapshot slot is released.
  - Pending tx/epoch requests of a removed peer are re-requested or dropped, and verification
    queue bytes are released.
- **Ban scores.** Values match 6.8 (100/50/20/10/5); the score decays by 1 point per minute;
  circuit bans last at most 1 h; a `BlockNotFound` costs nothing.
