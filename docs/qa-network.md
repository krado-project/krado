# QA: network and node (branch `net-qa`, 2026-10-24)

Bug hunt over the P2P layer, sync, mempool and relay, the node RPC and the aggregator overlay.
Every finding below that is marked *confirmed* has a regression test that fails on `build/main`
(historical-commit-027) and passes on this branch, or is `#[ignore]`d when the fix needs a protocol, spec or
design decision. *Suspected* findings were found by reading the code; they have no test yet.

| Id | Area | Severity | Status | Test |
|---|---|---|---|---|
| N1 | sync: witness budget | high | confirmed, fixed | `kd-node` `net::sync::tests::a_parent_waiting_for_budget_is_not_starved_by_its_ready_children` |
| N2 | sync: download slots | medium | confirmed, fixed | `kd-node` `net::sync::tests::a_missing_parent_is_requested_although_its_descendants_fill_every_slot` |
| N3 | relay: bans while behind | high | confirmed, fixed | `kd-node/tests/net.rs::a_node_far_behind_does_not_ban_peers_relaying_valid_transactions` |
| N4 | relay: no re-request | medium | confirmed, fixed | `kd-node/tests/net.rs::a_transaction_is_requested_again_from_another_announcer` |
| N5 | relay: stem-pool probe (privacy) | medium | confirmed, fixed | `kd-node/tests/node.rs::a_bogus_copy_of_a_stem_transaction_is_checked_like_an_unknown_one` |
| N6 | mempool: same-tier eviction | low | confirmed, fixed | `kd-node` `mempool::tests::eviction_never_takes_an_entry_of_the_same_tier` |
| N7 | RPC: stalled bodies hold every slot | high (public bind) | confirmed, fixed (D135) | `kd-node/tests/rpc_access.rs::stalled_request_bodies_do_not_lock_out_other_clients`, `public_rpc_closes_stalled_and_idle_connections` |
| N8 | RPC: ~4 GB request bodies | high (public bind) | confirmed, fixed (D135) | `kd-node/tests/rpc_access.rs::rpc_body_limit_is_near_the_largest_block_valid_now`, `a_body_over_the_current_limit_is_refused` |
| N9 | overlay: inventory bound bypass | medium | confirmed, fixed | `kd-agg-net/tests/sim.rs::inventory_per_position_stays_bounded_when_hints_become_held` |
| N10 | P2P: network id without genesis | medium | known, fixed (D134) | `kd-node/tests/net.rs::a_node_of_another_genesis_is_refused_without_banning_its_address` |
| N11 | overlay: late reply penalised | low | confirmed, fixed | `kd-agg-net/tests/sim.rs::a_late_node_reply_is_not_penalised_while_it_is_fetched_elsewhere` |
| N12 | overlay: `HELD` slots crowded out by fakes | medium | confirmed, fixed (D142); `HINT` flooding priced by hashcash stamps (D186, option (c)) | `kd-agg-net/tests/sim.rs::four_fake_held_ids_do_not_crowd_out_another_holders_announcement`, `an_announcement_without_its_stamp_is_refused_and_not_relayed` |
| N13 | overlay: claimant preference by a copied claim id | medium | confirmed, fixed (D142) | `kd-agg-net/tests/sim.rs::a_fake_hint_naming_a_live_claim_does_not_outrank_a_held_proof`, `a_fake_held_proof_naming_a_live_claim_costs_one_failed_fetch` |
| N14 | overlay: refused proof fetched again every tick | medium | confirmed, fixed (D142) | `kd-agg-net/tests/sim.rs::a_proof_the_store_refuses_is_not_fetched_again` |
| N15 | overlay: local verifier errors punished | medium | confirmed, fixed (D142) | `kd-agg-net/tests/sim.rs::a_local_verifier_failure_is_not_punished` |
| N16 | overlay: anyone can void a claim | low | confirmed, fixed: garbage-proof path (D142), `AggRelease` by a claim secret (D144) | `kd-agg-net/tests/sim.rs::a_garbage_proof_naming_anothers_claim_does_not_void_it`, `a_release_without_the_claim_secret_is_ignored` |
| N17 | RPC: manifest input collected per request under the node lock | medium (public bind) | confirmed, fixed (D142) | `kd-node/tests/manifest_rpc.rs::concurrent_manifest_requests_walk_the_chain_once` |
| N18 | RPC: garbage proofs verified for free | medium (public bind) | confirmed, fixed (D142) | `kd-node/tests/rpc_access.rs::a_public_client_sending_invalid_proofs_backs_off` |
| N19 | relay: own transaction fluffed after a failed stem send (privacy) | medium | confirmed, fixed (D143) | `kd-node/tests/net.rs::an_own_transaction_the_stem_relay_cannot_take_is_held_not_fluffed` |
| N20 | relay: refusals never forgotten | medium | confirmed, fixed (D143) | `kd-node/tests/net.rs::a_transaction_refused_before_a_tip_change_is_requested_again` |

## N1 — Sync stall: complete blocks keep the witness budget from their missing parent

- **Area:** header-first block download (`crates/kd-node/src/net/sync.rs`, `Download`).
- **Severity:** high (a permanent sync stall until restart; reachable without an attacker).
- **Problem:** before a block's witnesses are fetched, `Σ WITNESS_MAX` of its transactions is
  reserved against the 512 MiB budget (06 §6.8). A block whose body arrives while the budget is
  full waits in `AwaitBudget`; a complete block (`Ready`) keeps its (actual) bytes reserved
  until it is handed over, which needs its parent. Bodies arrive out of order (16 per peer,
  several peers): when the descendants of block `h` arrive first and fill the budget, `h` waits
  for budget that only `h`'s own submission could free. Nothing times out in `AwaitBudget` or
  `Ready`, so the node never connects another block. With large blocks (a block's
  `Σ WITNESS_MAX` above about a third of the budget) two early children suffice; with smaller
  ones a peer that serves its blocks' witnesses padded to `WITNESS_MAX` (they are only checked
  at submission, which never comes) fills the budget with a few connections.
- **Reproduction:** the unit test: budget for one 2-transaction block; the child's body and
  witnesses arrive first, then the parent's body (`Deferred`); the parent is never started.
- **Fix:** `Download::start_deferred` drops the highest complete blocks above the lowest waiting
  block (they are fetched again) until it fits. Blocks below it, and blocks still collecting
  witnesses, are not touched; a dropped block is re-requested and then waits for budget itself.

## N2 — Sync stall: complete blocks keep every download slot from their missing parent

- **Area:** `Download::schedule_except`.
- **Severity:** medium (permanent stall; needs a parent that is temporarily unobtainable).
- **Problem:** at most 128 blocks are in progress (06 §6.8), and `Ready` blocks count. When a
  block's every live source answers `BlockNotFound` (e.g. snapshot-synced peers without the
  body), it is skipped for 30 s and its slot goes to a higher block. Once all 128 slots hold
  complete descendants of it, the parent is never requested again, even after a peer that has
  it connects.
- **Fix:** with no free slot, a schedulable queued block takes the slot of the highest complete
  block above it (that block is queued again).

## N3 — A node far behind bans the honest peers that relay transactions to it

- **Area:** transaction relay (`crates/kd-node/src/net/manager.rs`).
- **Severity:** high (a syncing node can ban the peers it syncs from; each ban is 24 h on the
  whole address).
- **Problem:** the 1-byte anchor (03 §3.5) is resolved against the verifying node's own tip.
  A node `d` blocks behind the transaction's creator resolves the anchor of a fresh transaction
  out of its window (rejected, but the wtxid then stays in the 50 000-entry reject list after
  the node caught up), or, for `157 ≤ d ≤ 256` (window 100, anchor at the tip), to a wrong
  block inside its window: the valid proof fails and the relaying peer gets 100 points for an
  "invalid proof". The node accepted `InvTx` regardless of how far behind it was.
- **Reproduction:** the net test: node B holds 60 of A's 260 blocks; a peer at height 260
  relays a valid transaction of A's tip; B bans it.
- **Fix:** relayed transactions are not requested (and `StemTx` not verified) while the node is
  more than 9 blocks (`TX_RELAY_MAX_LAG`) behind the announcing peer's height (its `Hello` or
  the headers and compact blocks it delivered) or behind the highest checked header it is
  downloading (proof of work, so not forgeable cheaply). A lying peer only stops its own
  transactions from being taken. A proof that fails while the node is behind is not penalised,
  and rejects while behind are not remembered.

## N4 — A transaction is never requested from a second announcer

- **Area:** `on_inv_tx`, request timeouts.
- **Severity:** medium (relay censorship towards a node; costs the attacker nothing, unanswered
  `GetTx` is not penalised in 06 §6.8).
- **Problem:** an `InvTx` for a wtxid already requested from another peer was dropped without
  remembering its announcer. If the first announcer never answers, the request times out and
  nothing asks the others (they do not announce again: they know we were told). A peer that
  announces every transaction first and never serves it keeps them out of the victim's
  mempool and block templates.
- **Fix:** up to 4 further announcers are remembered per requested wtxid; on a timeout or a
  disconnect of the requested peer the next one is asked. Also: a wtxid listed twice in one
  `InvTx` is requested once (the per-peer request counter drifted before).

## N5 — A bogus copy of a stem transaction reveals that the node holds it

- **Area:** mempool policy before the proof check (`NodeCore::prepare_tx`), Dandelion++ privacy
  (06 §6.3, D55).
- **Severity:** medium (privacy: maps the stem path).
- **Problem:** pool policy runs before the proof check, and a copy (`Tx` after `InvTx`, or
  `StemTx`) of a transaction held in the stem pool was refused as a duplicate without checking
  its proof. A peer that knows a stem transaction's txid (any node on the stem path) sends it
  with a garbage witness to many nodes: a node that holds it does not penalise the sender (and
  fluffs it at once, or marks the sender as knowing it), a node that does not hold it checks the
  proof and bans the sender.
- **Fix:** before the proof check, a copy with another witness than the stem pool's passes the
  pool policy; the proof is checked as for an unknown transaction, and only a valid one meets
  the pools' duplicate check afterwards (`commit_tx`). An identical copy (same wtxid) is still a
  duplicate: only a peer that holds the real witness can send it. Remaining (not fixed): a stem
  transaction fluffed by an identical copy is announced without a verification delay.

## N6 — Mempool eviction takes entries of the same tier

- **Area:** `Mempool::plan`.
- **Severity:** low.
- **Problem:** 06 §6.3: a newcomer evicts entries only if each has a strictly lower tier. The
  code compared `(tier, newest first, txid)`: a same-tier entry added in the same second with a
  smaller txid, or a newer same-tier entry when a promoted stem transaction (which keeps its
  older arrival time) is admitted, was evicted.
- **Fix:** compare the tier only.

## N7 — RPC: sixteen stalled request bodies lock every other client out

- **Area:** node RPC (`crates/kd-node/src/rpc.rs`, jsonrpsee 0.26).
- **Severity:** high on a public bind (`--rpc-allow-public`, as on the live devnet); none on a
  loopback bind (06 §6.8 trusts local clients).
- **Problem:** jsonrpsee takes one of the 16 slots (`max_connections`) per HTTP request after the
  headers and releases it when the response is done; the body is read without any timeout (and
  hyper runs without a header-read timer). Sixteen sockets that send a request's headers and
  then stall make every other request fail with HTTP 429 for as long as they stay open.
  Related (suspected, not tested): idle keep-alive connections are not limited at all and can
  exhaust the process's file descriptors, which P2P shares.
- **Test:** ignored; it fails (429 for a minute) and needs a decision.
- **Options:** (a) a body-read deadline and an idle timeout per connection (cheap; limits a
  single slow client, but a client that reconnects keeps the slots busy); (b) per-address limits
  on a public bind (e.g. 4 concurrent requests and a connection cap per IP); (c) keep the RPC
  loopback-only as 06 §6.8 says and serve public users through a reverse proxy with its own
  limits. **Recommendation:** (c) for the devnet now; (a)+(b) as a "public mode" if a public RPC
  is to be supported.
- **Fix (D135, user decision 2026-10-24: (a)+(b), a public RPC for light wallets is supported):**
  on a public bind the daemon runs its own accept loop (`kd_node::rpc::http`, HTTP/1.1 only):
  at most 64 connections, 8 per client address and 4 requests in progress per client address
  (IPv4 address, IPv6 /64; beyond: the connection is closed, the request gets 429); request line
  and headers within 10 s (also the keep-alive idle timeout); request bodies at ≥ 16 KiB/s after
  a 10 s grace; a response write without progress for 30 s closes the connection. A loopback
  bind is unchanged (trusted). The test plays the attacker and the honest client from distinct
  loopback source addresses (127.0.0.2, 127.0.0.3; Linux routes all of 127.0.0.0/8 to `lo`):
  the honest client is served at once while the attacker's sixteen stalled requests hold only
  its address's share.

## N8 — RPC: request bodies of about 4 GB

- **Area:** node RPC body limit (06 §6.8: hex of the largest block at the long-term median,
  `2 · 50 · M_L` weight units; the factor 50 is `SHORT_TERM_CAP`, 10 since D149, so the bound
  is now `2 · SHORT_TERM_CAP · M_L`).
- **Severity:** high on a public bind.
- **Problem:** at the floor median the limit is 4 001 048 576 B, about 50 times the largest block
  valid at that median (`2 · M_S`). jsonrpsee buffers the body in full before parsing; a valid
  request is copied again (params string, hex decoding). A few concurrent maximal requests
  exhaust the memory of a typical server.
- **Test:** ignored (`rpc_body_limit_is_near_the_largest_block_valid_now`).
- **Options:** (a) size the limit for the largest block valid now (`2 · M_S` at the current
  short-term median, recomputed when the medians change, plus a margin): needs a spec change of
  06 §6.8; (b) keep the spec bound on loopback and a smaller fixed one on a public bind;
  (c) leave it (loopback only). **Recommendation:** (a).
- **Fix (D135, user decision 2026-10-24: (a)):** request bodies are limited to the hex of the
  largest block valid now, `2 · M_S` at the current short-term median plus 1 MiB
  (81 048 576 B at the floor), enforced by an HTTP middleware that reads the limit per request
  (`Content-Length` above it: 413 before the body is read; a chunked body growing past it
  fails); the limit is recomputed every second (without blocking on the node lock) and by
  `get_info` / `get_block_template`, and reported as `max_rpc_body`. jsonrpsee's own request
  limit, fixed when the server is built, is set to the transport maximum. Responses keep the
  long-term bound (`max_rpc_response`).

## N9 — Overlay: the per-position inventory bound is bypassed

- **Area:** aggregator overlay engine (`crates/kd-agg-net/src/engine.rs`, `add_alt`).
- **Severity:** medium (unbounded memory per position, amplified by flooding).
- **Problem:** 06 §6.10.5 allows 4 `HELD` and 4 `HINT` alternatives per position. The bound was
  checked only for new proof ids; a `HELD` for an id known as `HINT` turned it into a held one
  without a check and freed a hint slot. Hinting 4 ids, then announcing them `HELD`, then 4 new
  ids, and so on, grew the inventory without bound, and every new id was flooded to all peers.
- **Fix:** a hint becomes held only while fewer than 4 alternatives are held.

## N10 — The P2P network id does not include the genesis (known, fixed by D134)

Reported to the user before this round. `network_id = KDF("network", name)` (06 §6.7) was the
same for every devnet (and every genesis override): a node of another genesis passed the
handshake and was banned only after repeated "headers do not connect" (20 points each), and the
ban covered the whole address (an honest node on the same host).
**Options:** (a) include the genesis block id in `network_id` (a wire change: protocol version
or a new decision); (b) add the genesis id to `Hello` and disconnect without a ban on a
mismatch; (c) disconnect without a ban when the first `Headers` reply does not connect to the
genesis. **Recommendation:** (a) before the testnet, since all deployed nodes are devnets.
**Fix (user decision 2026-10-24, option (a), D134):** `network_id = KDF("network", name,
genesis_id, 32)` with the genesis in effect (devnet overrides applied; `T_A` stays outside,
D129), in `kradod` (`Config::network_id`), in `krado-aggregator`'s overlay (the genesis of the
node it follows) and in the vectors / Python reference. A `network_id` mismatch was already a
plain disconnect in the handshake (no ban score), so a node of another genesis is now refused
there and its address is not banned; the test is no longer ignored.

## N11 — Overlay: a late `AggNode` reply is penalised while the proof is re-fetched

- **Area:** `Engine::on_node`.
- **Severity:** low (5 points per occurrence for an honest but slow peer).
- **Problem:** a reply to a fetch that timed out is not penalised, but only while no other fetch
  of the proof is in flight; once it was re-fetched from another peer, the late reply hit
  "AggNode from another peer" (5 points).
- **Fix:** such a late reply is ignored without a penalty.

Findings N12–N18 were "suspected" items of this report (found by reading the code); the owner
decided on 2026-11-13 that they be confirmed or refuted and fixed before the testnet (branch
`qa-suspected`). Each test below fails on `build/main` (historical-commit-002) and passes with the fix; N15
and N17 needed a small change of the test to compile there (the backend's former error
`Structure("unknown manifest")` for the new `Unavailable`, and the walk counter
`NodeCore::manifest_walks`, added alone).

## N12 — Overlay: four fake `HELD` ids crowd out every later holder of a position

- **Area:** `Engine::add_alt` (06 §6.10.5).
- **Severity:** medium (loss of coordination: real proofs are not announced on, assemblers do
  not learn of them and prove the task again; costs the attacker nothing until fetched).
- **Problem:** the bound "4 `HELD` and 4 `HINT` alternatives per position" was first come over all
  peers and counted failed and unverified alternatives. A peer that announced four fake ids at a
  position first (claims tell it which positions are being worked on) made the real proof's
  `HELD` from its prover be dropped, and not flooded on.
- **Fix (D142):** the `HELD` bound is per announcing peer: 2 unverified alternatives per peer and
  position (failed ones included, so it cannot replace them; a further `HELD` of that peer is
  recorded as a `HINT`). An honest peer announces `HELD` only for proofs it verified, so a holder
  is accountable (20 points if it does not serve, 50 or 100 if the proof is invalid). `HINT`s:
  at most 4 per position that have not failed, and at most 8 failed alternatives remembered.
  Memory stays bounded by the connected peers: a disconnected peer's unverified, unfailed
  announcements are forgotten.
- **Open (protocol level):** `HINT`s are free and flooded; one connection can announce 4 fake
  `HINT`s per position at the start of an epoch, they spread over the whole overlay and fill the
  hint slots everywhere, so that real proofs are known only to their prover's direct peers
  (`HELD`). Per-peer hint quotas do not help (honest relays forward the attacker's hints and
  would spend their quota on them). Liveness is kept (fakes are tried after real alternatives
  once they fail; a participant that cannot fetch a proof proves the task itself), the loss is
  coordination. **Options:** (a) accept it (the design's stated worst case is "no
  coordination", design §4.5); (b) relay announcements one hop only as `HINT` and further only
  after verifying (`HELD`): bounded per accountable holder, but proofs travel slower and every
  relay fetches what it announces; (c) a hashcash stamp per announcement (design Q3 (b), priced
  per id); (d) larger hint slots with eviction of the newest unverified hint (the attacker keeps
  sending). **Recommendation:** (a) for the testnet, revisit with measurements; (c) if abused.
- **Decision (owner, 2026-11-15; D186):** (c) before the testnet. Every `AggHave` entry carries
  a hashcash stamp over the announcement (epoch, manifest, position, relation, proof id,
  payees; not `flag`, `hops`, `claim_id`) priced at `2^16` hashes per credited unit of the
  position, capped at `2^12` units (06 §6.10.3). Receivers check it before recording or
  relaying (one SHA3-256), score an invalid stamp 100 and flood each proof id at most once per
  epoch. Measured: an honest prover spends ≈ 0.6 % of its proving CPU; filling every hint slot
  of a design-load epoch once costs an attacker ≈ 7 core-hours (≈ 2 % of proving the epoch).
  Both shares were measured against Poseidon2 node proofs; since D191 step 2 proving a node
  proof takes ×1.5–1.6 as long (`docs/benchmarks/epoch-params.md` "Poseidon1 node proofs"), so
  they are now about 0.4 % and 1.3 % (the stamp cost itself is unchanged).
  Residual: GPUs compute SHA3 far cheaper than CPUs. Tests:
  `kd-agg-net/tests/sim.rs::an_announcement_without_its_stamp_is_refused_and_not_relayed`,
  `a_stamp_is_bound_to_its_announcement_and_priced_by_its_position`,
  `a_replayed_stamped_announcement_is_not_flooded_again`.

## N13 — Overlay: a fake announcement naming a public claim id outranks real proofs

- **Area:** `Engine::best_alt` (06 §6.10.4).
- **Severity:** medium (assembly delayed by three fetch rounds, about 5 minutes per fake and
  position on the real network; repeatable with fresh ids).
- **Problem:** the assembler prefers the alternative of a live claimant of the position, judged
  by the claim id the announcement names. Claim ids are flooded; a fake `HINT` copying one,
  announced before the claimant's proof, outranked the claimant's own `HELD` proof and our own;
  it was fetched first and kept that rank until it failed after three rounds.
- **Fix (D142):** among unverified alternatives, those whose fetch has not failed come first,
  then `HELD` before `HINT`, then the first seen; an alternative is a claimant's only until a
  fetch of it fails or it does not verify; a position prefers claimants only until one
  claimant's alternative failed there (`MAX_CLAIMANT_MISSES = 1`). A fake `HINT` never outranks a
  `HELD` proof; a fake `HELD` (accountable, 2 per peer and position) delays an assembly by one
  failed fetch. Without authenticated claims the preference stays best effort (N16).

## N14 — Overlay: a proof the store refuses is fetched and verified again on every tick

- **Area:** `Engine::on_verified`.
- **Severity:** medium (≈ 1.5 MB fetched and a verification per second per such proof, for as
  long as the position is assembled; reachable without an attacker once the 4 GiB quota or the
  4 alternatives of a position are used up).
- **Problem:** after a successful verification the store may refuse a proof (`Full`); the
  alternative stayed usable and not local, so the next tick wanted it again.
- **Fix (D142):** a refused proof is marked failed (unusable to us, no penalty); a new holder's
  `HELD` makes it usable again.

## N15 — Overlay: local verifier failures are punished as invalid proofs

- **Area:** `Engine::on_verified`, `kd-aggregator` `Backend::verify_artifact`, the runtime's
  verifier task.
- **Severity:** medium (honest peers banned for 24 h: 100 points for the sender, 50 for every
  other holder).
- **Problem:** every verification error was an invalid proof. The aggregator drops an epoch's
  work in its backend before the engine processes the drop (a control message), so a
  verification in flight returned "unknown manifest" for a valid proof; a panicking or cancelled
  verifier task likewise.
- **Fix (D142):** a new `VerifyError::Unavailable` for local failures ("unknown manifest", a
  failed verifier task); the proof is unusable to us, without a penalty and without counting
  against its holders. A result for an epoch the engine no longer has is ignored.

## N16 — Overlay: any peer can void another participant's claim

- **Area:** `Engine::on_verified`, `Engine::on_release`, claims (06 §6.10.4).
- **Severity:** low (claims are hints; the effect is duplicate work and the loss of the
  claimant's preference at assembly, the "no coordination" case of design §4.5).
- **Problem:** (1) a proof that failed verification removed the claim its announcement named, as
  "fake evidence"; claim ids are public, so a garbage proof naming another participant's claim
  voided it (at the cost of a ban at the fetching node). (2) `AggRelease` removes any claim by
  id from any peer and is flooded on, so one message removes a claim overlay-wide.
- **Fix of (1) (D142):** a failed proof no longer voids a claim; to keep the reason for the old
  rule (fake evidence prolonging a fake claim), only a verified proof extends a claim now.
- **(2) was by design** (claims are free, unauthenticated hints, design Q3 (a), user decision);
  authenticating it is a protocol change. **Options for the owner:** (a) keep it (a griefer who
  releases claims gets what fake claims already give it); (b) **claim secret**:
  `claim_id = SHA3-256("krado/v1/agg-claim" ‖ secret)[..16]` and `AggRelease` carries the 16-byte
  `secret` instead of the id (same sizes; receivers hash it): only the claimant can release; a
  wire semantics change of `AggRelease` (overlay protocol version 2 or a flag day before the
  testnet, no consensus impact); (c) without a wire change, honour an `AggRelease` only from the
  peer that delivered the claim first (an honest release travelling another path is then
  ignored and the claim expires by its lease; an attacker can still release the claims it
  relayed first); (d) signed claims (an ML-DSA key per claim: about 2.4 KB per claim and
  release). **Recommendation:** (b) before the testnet (cheap, and it also gives later
  mechanisms a way to authenticate a claimant, e.g. a MAC over a proof id with a key derived
  from the secret and revealed at release); otherwise (a).
- **Fix of (2) (D144, owner decision 2026-11-13: option (b)):** a claimant draws a random
  16-byte secret and claims under `claim_id = SHA3-256("krado/v1/agg-claim" ‖ secret)[..16]`;
  `AggRelease` carries the secrets (same sizes) and removes only the claim whose id is a
  secret's hash; a secret that matches no live claim is ignored, not relayed and not penalised.
  In closed mode `AggAssign` carries the secret, so the helper can release the claim the
  coordinator floods. Overlay protocol version 2; version-1 peers are disconnected without a
  penalty. Tests (`kd-agg-net/tests/sim.rs`): `a_release_without_the_claim_secret_is_ignored`,
  `an_own_release_reveals_the_secret_of_its_claim`,
  `a_coordinator_hands_the_claim_secret_to_its_helper`,
  `a_helper_releases_an_assigned_claim_with_its_secret`; `codec::tests::claim_ids_hash_their_secret`;
  `kd-agg-net/tests/overlay_tls.rs::alpn_service_bit_and_oversize_frames` (a version-1 `Hello`
  is refused).

## N17 — RPC: concurrent `get_epoch_manifest` requests each walk the chain under the node lock

- **Area:** `get_epoch_manifest` (`crates/kd-node/src/rpc.rs`), `NodeCore::manifest_input`.
- **Severity:** medium on a public bind (block processing waits for the node lock).
- **Problem:** a successful build was cached per epoch and branch, but the cache was checked
  before the input was collected: requests arriving before the first build finished each
  collected the input again (main-chain ids from genesis, the header records recomputed from
  genesis and the boundary state with its nullifier tree, all under the node lock) and replayed
  the epoch. Eight concurrent requests walked the chain eight times. With more buildable epochs
  than cache entries (8; epochs whose claim is late keep their boundaries), a client cycling
  through them also missed the cache on every request.
- **Fix (D142):** one build at a time (a build mutex taken before the node lock; the cache is
  checked again under it): concurrent requests wait and find the result cached, so an epoch's
  input is collected once per branch, and builds of different epochs are serialised with their
  replays (outside the node lock) in between, which bounds the share of the node lock that
  manifest builds can take even when the cache is cycled.
- **Not changed:** the walk itself is O(height) under the lock (once per epoch and branch);
  keeping the header records of kept boundaries would make it O(epoch).

## N18 — RPC: garbage proofs are verified at no cost to the caller

- **Area:** `send_raw_transaction`, `submit_epoch_proof` (`crates/kd-node/src/rpc.rs`,
  `rpc/gate.rs`, `rpc/http.rs`).
- **Severity:** medium on a public bind (CPU taken from block and relay verification).
- **Problem:** since D135 the proof is verified without the node lock and each client address
  has at most 4 requests in progress, but a client could repeat garbage proofs back to back,
  each verified in full; 16 requests in progress over all clients kept 16 verifications running
  (4 per client address, a few addresses). The cheap checks before the proof (decoding,
  `prepare_tx`: anchor, nullifiers, fee) cannot tell a garbage proof (a statement-valid
  transaction with random proof bytes passes them); there is no cheaper check of a STARK.
- **Fix (D142):** the public listeners attach the client key (address or Tor circuit) to each
  request; proofs of public clients are verified at most half the CPUs at once over all of them
  (at least one; further requests wait), and a client whose proof did not verify waits 1 s
  before its next verification, doubling per further invalid proof up to 10 min, forgotten
  10 min after its last; requests during the wait are refused before any work (−32005). Honest
  wallets do not send invalid proofs; other clients are not affected. Loopback clients (the
  local wallet, the aggregator's `submit_epoch_proof`) are not limited.

## N19 — Relay: an own transaction is fluffed by its originator after a failed stem send

- **Area:** Dandelion++ routing of own transactions (`crates/kd-node/src/net/manager.rs`,
  `route_own`).
- **Severity:** medium (privacy: reveals the origin of a transaction; reachable without an
  attacker under load, and a stem relay can cause it by not reading).
- **Problem:** `Dandelion::route_own` arms the embargo when it chooses a relay; the manager then
  removed the transaction from the held queue whether or not `send` succeeded. When the relay's
  outgoing queue was full the `StemTx` was dropped, nobody else had the transaction, and when
  the embargo expired (30–60 s) the originator fluffed it, i.e. it was the first node to
  announce it, which Dandelion++ must hide (D43: own transactions are held, never fluffed first).
- **Reproduction:** the test: A's only outbound peer R stops reading and sends `Ping`s until A's
  queue of `Pong`s towards R is full; A's own transaction then reached A's mempool (fluffed)
  after the 1–2 s embargo of the tests.
- **Fix (D143):** a failed stem send cancels the embargo (`Dandelion::own_not_sent`) and keeps
  the transaction held; it is routed again on every tick, like an own transaction without an
  outbound peer, and sent once R reads again. Bounds: the held queue holds own transactions of
  the stem pool only, without duplicates, and an entry leaves it with the transaction (mined,
  dropped with its anchor); a new epoch (at most 10 min) may pick other relays.

## N20 — Relay: refused transactions are never requested again

- **Area:** transaction relay (`crates/kd-node/src/net/manager.rs`, `rejects`).
- **Severity:** medium (valid transactions kept out of a node's mempool; partly addressed by
  N3, which stopped adding refusals while the node is far behind).
- **Problem:** the list of refused `wtxid`s (50 000 entries, oldest forgotten first) was never
  cleared, so a transaction refused for a reason that a new block removes stayed unrequested:
  an anchor in a block that had not arrived yet (a peer one block ahead), a full pool, a
  conflict, or a reorganisation.
- **Reproduction:** the test: a transaction anchored at block 2 is relayed to A at height 1 and
  refused ("anchor out of window", without penalty); after A connected block 2 a peer announces
  it again and A never requested it.
- **Fix (D143):** the list is cleared whenever the tip changes, as Bitcoin Core's
  `recentRejects`. No new cost: a forgotten transaction is requested only when announced again,
  at most once per tip, the checks before the proof are cheap, and an invalid proof bans its
  sender, as for a fresh `wtxid`.

Findings N19 and N20 were the last "suspected" items of this report (branch `relay-qa`). Both
tests fail on `main` historical-commit-025 and pass with the fix.

The former RPC and overlay items are N12–N18 above; `submit_block` checks the proof of work
without the node lock since D135.

## Node audit of 2026-11-15: the P2P findings (branch `fix-p2p`)

The P2P part of `docs/reviews/node-audit-2026-11-15/p2p.md` and F1/F2 of `dynamic.md`, fixed
under the owner decisions D177 (network zones), D178 (seeds as Monero's) and the hardening
decision D181 (spec 06 §6.3, §6.8). H1 (`get_net_stats` on public listeners) belongs to the RPC
work. Tests are in `crates/kd-node/tests/net_hardening.rs` unless named otherwise; each fails
without its fix.

| Finding | Fix | Test |
|---|---|---|
| C1 one TLS key on clearnet and onion | one ephemeral certificate per listener (also the overlay's and P2Pool's) | `kd-p2p/tests/transport.rs::every_listener_presents_its_own_certificate` |
| C2 markers across networks | network zones: books, endpoint tables, bans, anchors, `Hello` per zone; RPC listeners per zone | `zones_never_serve_what_they_learned_in_the_other_zone`, `kd-node/tests/net.rs::public_rpc_endpoints_spread_through_gossip` |
| H2 `GetTx` probe | `GetTx` only for transactions announced to the peer | `get_tx_serves_only_transactions_announced_to_the_peer` |
| H3 ban evasion by disconnecting | tombstones (keys of left peers), verification back-off per key | `a_peer_that_leaves_before_its_invalid_proof_is_checked_is_sanctioned`, `ban::tests` |
| H4 onion slots held | onion inbound eviction (per circuit, random without ids) | `a_full_set_of_onion_slots_evicts_for_a_newcomer` |
| H5 exits banned for 24 h | inbound clearnet addresses discouraged, not banned | `a_misbehaving_inbound_address_is_discouraged_not_banned` |
| H6 snapshot slots held | slot only by data, kept only by chunks, 10 min hold, rotation | `kd-p2p/tests/snapshot.rs::serve_slots_rotate_and_are_not_held_by_cheap_requests` |
| H7 witness decode under the lock | raw bytes copied under the lock, decoded per request outside; empty requests read nothing; per-peer read budget | `net::peer::tests::witness_spans_find_each_witness` (lock time is not observable in a test) |
| H8 eclipse of Tor-only nodes | random selection, 70 % verified, no inbound claims, separate outbound limits per zone (D197; before, Tor slots shared by zones), per-Tor-peer source groups, persisted books/bans/anchors | `net::manager::tests::outbound_picks_are_random_and_prefer_verified`, `the_onion_zone_never_exceeds_its_limit_in_any_arrival_order`, `zone_state_and_anchors_survive_a_restart`, `net::persist::tests`, `net::addrbook::tests::books_survive_export_and_import` |
| M1 own-only stem connection | one Dandelion++ state over the Tor relays for every stem transaction | `the_origin_of_a_tx_proxy_only_transaction_stays_hidden` |
| M2 announcer censorship | every announcer kept (1024 per peer), outbound first, inbound-only after 2 s, random | `silent_inbound_announcers_do_not_delay_a_transaction` |
| M3 epoch request table | ≤ 16 per peer, only epochs whose last block is connected | `epoch_proof_requests_are_bounded_per_peer` |
| M4 / F1 frames outside the budget | frame budget (256 MiB, inbound half), large replies only while owed, oversized discarded unread | `unsolicited_large_frames_are_discarded_unread`, `kd-p2p/tests/framing.rs::{discarded_frames_are_consumed_unbuffered, large_payloads_hold_the_frame_budget}`, `net::peer::tests::large_replies_are_read_only_while_owed` |
| M5 no stream isolation | random SOCKS credentials per connection | `every_tor_connection_has_its_own_socks_credentials` |
| M6 Tor timeouts | rate-based frame deadline, liveness by bytes, `Pong` first, no timeout score while sending | `a_busy_peer_is_alive_without_its_pong`, `kd-p2p/tests/framing.rs::frames_get_time_in_proportion_to_their_size` |
| L1 `ONION` on clearnet | per zone | in `zones_never_serve_what_they_learned_in_the_other_zone` |
| L2 onion endpoint through exits | zone and direct-connection rule | `an_onion_endpoint_is_not_sent_through_a_tor_exit` |
| L3 /64 eviction groups | /16 and /32 groups, random ties | (code; covered by the eviction tests above) |
| L4 fluff without delay | per-peer exponential delay (mean 5 s), batched | `fluff_announcements_wait_for_their_delay` |
| L5 `Hello` height resync | no resync after a reply with nothing new | `an_empty_header_reply_ends_the_resync_with_a_lying_peer` |
| L6 presync scan | one set per batch | (code) |
| L7 own transaction dropped on a full queue | awaited send | (code; a full command queue is not reproducible in a test) |
| L8 (N5 residual) | identical stem copy fluffed after a sampled verification time | (code; the mock verifier takes no measurable time) |
| Q1 frame copy | large payloads written without a copy | (framing round trips) |
| Q2 one `InvTx` per transaction | batched per peer | (with L4) |
| D178 seeds | address lists only, then disconnect; `--exclusive-peer` | `seeds_are_only_asked_for_addresses`, `an_unreachable_peer_falls_back_to_seeds_exclusive_peers_do_not`, `kd-node/tests/net.rs::empty_address_book_bootstraps_from_seeds`, `config::tests::seeds_are_disabled_only_by_exclusive_peers` |
| F5 duplicated policy tables | the node's request buckets come from `MessageType::request_rate`; the unused `SnapshotError::ban_score` removed | `net::peer::tests::request_limits_follow_the_protocol_table`, `net::ban::tests::scores_are_those_of_the_spec` |
| F2 (P2P half) untested ban paths | — | `unsolicited_replies_cost_five_points_each`, `header_faults_cost_their_scores`, `block_download_faults_cost_their_scores`, `compact_block_faults_cost_their_scores`, `transaction_faults_cost_their_scores`, `an_invalid_epoch_proof_costs_its_score`, `full_block_witness_faults_cost_their_scores` |

The two compound attacks of the report have a test each:
`a_tor_only_node_is_not_eclipsed_by_the_audit_chain` (H4 + H5 + H8: the exit discouraged instead
of banned, and since D197 each zone with its own outbound slots, the attacker's onion list
arriving first) and
`the_origin_of_a_tx_proxy_only_transaction_stays_hidden` (H2 + M1 + H8).

Not covered by a test of their own: the F2 site "long low-work header chain" (needs a main
chain longer than `undo_horizon + 4000` blocks) and the `Unsolicited` arm of
`on_witness_outcome` (its callers handle that outcome themselves, so it appears unreachable);
the snapshot-sync and tail-proof sites belong to the sync work.

## Covered without findings

- Crash recovery (multi-process devnet of real `kradod`, own genesis, ports 4010x, `--no-seeds`):
  node B synced from miner A and was killed with `kill -9` eight times during its sync (at
  heights 4, 15, 17, 29, 32 of 38), A twice while mining; every restart resumed from the stored
  state, B converged to A's tip, no errors in either log.

- Framing and message decoding (`kd-p2p`): length checked before allocation, per-type maxima,
  chunked payload allocation, counts checked against the remaining input, canonical varints,
  trailing bytes, `BlockNotFound` emptiness, `ChainProof` epoch binding.
- TLS accept path: ClientHello and handshake deadlines, pending-handshake limits per subnet.
- Peer task: outgoing byte budgets, incoming budgets, token buckets, snapshot serving slots.
- Header-first sync: headers checked (linkage, MTP, FTL, ASERT, economic rules, PoW off the
  lock), low-work chains bounded, `BlockNotFound` handling, timeouts and late replies.
- Mempool and Dandelion++ bounds (see the reviewer notes in the commit history): request caps,
  verification queue, embargo cap, `known_txs`, `rejects`, `expired_requests` bounded.
