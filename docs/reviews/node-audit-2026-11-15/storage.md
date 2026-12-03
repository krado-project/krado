# kradod audit: persistence, crash consistency, mempool, mining, daemon lifecycle, configuration

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Scope: `main` @ historical-commit-022 (read-only worktree). Files read: `crates/kd-storage/src/lib.rs`,
`crates/kd-node/src/{node.rs, chain.rs, mempool.rs, miner.rs, pow.rs, backend.rs, main.rs, config.rs}`,
`crates/kd-node/src/node/{boundary.rs, headersync.rs (install/commit_snapshot), history.rs, recent.rs, snapdl.rs, tailproofs.rs}`,
the relevant parts of `crates/kd-consensus/src/{state.rs, state/snapshot.rs, econ.rs, params.rs}`,
`crates/kd-tls/src/server.rs` (key files), `net/util.rs`, `net/manager.rs` (submit handling, Hello), `rpc.rs`
(send_raw_transaction, get_block_template, submit_block), and redb 4.3.0 (file locking, durability).
Nothing was built or run.

Severity counts: **critical 0, high 0, medium 3, low 12, quality 6.**

---

## Medium

### M1. A panic under the node lock turns the daemon into a silent zombie (no `panic = "abort"`, poisoned lock is never fatal)
- Where: `Cargo.toml` `[profile.release]` / `[profile.dist]` (no `panic = "abort"`, no panic hook anywhere);
  `crates/kd-node/src/net/util.rs:16-31` (`with_node` maps a poisoned lock or a panicked blocking task to `None`);
  `crates/kd-node/src/rpc.rs:309-313` (returns JSON-RPC error "node lock poisoned"); `crates/kd-node/src/miner.rs:178-181`
  (miner thread just returns); `crates/kd-node/src/main.rs:421-424` (only signals / stdin end the process).
- Scenario: any panic while `NodeCore` is locked (an indexing/arithmetic bug in consensus code reached by a crafted block or
  transaction, an allocator abort excluded) unwinds inside `spawn_blocking`; tokio catches it, the `std::sync::Mutex` is
  poisoned. From then on every `with_node` returns `None` (P2P stops processing blocks/txs, the manager simply `break`s or
  returns), RPC answers `-32603 node lock poisoned`, the miner thread exits — but the process stays alive, keeps its P2P
  connections and listeners, so systemd/supervisors never restart it. A remotely triggerable panic (which other auditors
  hunt for) becomes a permanent, silent outage of the node instead of a crash + automatic restart. Additionally, a panic
  between `apply_block_with` and the storage commit in `connect` (`node.rs:1574-1637`) leaves the in-memory state ahead of
  the database; only a process restart (state rebuilt from storage) is a safe recovery.
- Fix: `panic = "abort"` in the release/dist profiles (or a panic hook that logs and `std::process::abort()`s), and treat a
  poisoned node lock as fatal (log + exit non-zero).
- Confidence: confirmed (code paths read; profiles grep'd).

### M2. Blocks that are not on the main chain are never deleted: bodies and witnesses of side branches, orphans, reorged-out and invalid blocks accumulate forever, also on pruned nodes
- Where: `crates/kd-node/src/node.rs:1519-1534` (`submit_block_with` stores header, body and witnesses in its own batch
  *before* the block is validated or connected); `node.rs:1686-1749` (`disconnect` keeps body/witnesses);
  `node.rs:978-1015` (`prune_witnesses` only visits `main_at(h)` ids); `node.rs:881-962` (`rebuild_to`), `history.rs:337-370`
  (`history_failed`) — none deletes the data of blocks leaving the main chain; `kd-storage` has no delete for `HEADERS` /
  `BLOCK_META` at all; `BLOCK_META.status` (incl. `STATUS_INVALID`) is written but never read (see L2); at startup only the
  main chain is loaded (`node.rs:460-484`), so after a restart these rows are unreachable garbage.
- Scenario: every stale/orphaned block (natural ~0.5–2 % of blocks), every block disconnected by a reorganisation and every
  PoW-valid but invalid block keeps up to a full block of witnesses (mainnet: ≈ 100 txs × ≈ 300 KB ≈ 30 MB at `2·Z`)
  plus its body, forever. On a pruned node (`--archive` off, the default) this defeats the purpose of witness pruning
  (05 §5.10): disk use grows without bound with the number of stale blocks (tens of GB per year are possible with full
  blocks). An attacker can add to it at the cost of PoW per block (any branch within the `undo_horizon` work margin,
  `node.rs:1484-1491`, is stored).
- Fix: delete witnesses (and, below the reorg horizon, bodies/headers) of blocks that are not on the main chain once they are
  deeper than `undo_horizon` (e.g. a `side_blocks` index by height swept in `prune_due`), and drop the witnesses of
  disconnected blocks once they fall below the horizon; at startup, garbage-collect stored blocks not on the main chain.
- Confidence: confirmed.

### M3. `--onion-bind` may be a non-loopback address (also with `--tor-only`), and that listener sends the node's onion address in `Hello` to whoever connects
- Where: `crates/kd-node/src/config.rs:312-337` (`check_anonymity`: `--tor-only` checks only `--p2p-bind`; `--onion-bind`
  must be loopback only together with `--onion-circuit-id`); `net/manager.rs:1217-1224` (every inbound connection on the
  onion listener is `onion_path`), `net/manager.rs:625-641` (`Hello.anon_address = own onion address` on `onion_path`).
- Scenario: an operator binds the onion listener to `0.0.0.0:<port>` (e.g. Tor in another container/host) without
  `--onion-circuit-id`. The node starts without warning. Any clearnet scanner connecting to `<IP>:<port>` is treated as a
  Tor peer and receives the node's own `.onion` address in `Hello` (and first in `Peers`), linking the onion service to the
  server's IP — exactly what D140 (onion address only over Tor) and D174 ("`--tor-only` … has no clearnet listener",
  06 §6.1) are meant to prevent. Such connections also escape IP-based bans ("never to the loopback address", bans per
  connection) and the per-address handshake limits.
- Fix: require a loopback `--onion-bind` unconditionally (as for `--rpc-onion-bind`, `config.rs:330-332`), or at least
  under `--tor-only` / with `--onion-address`, and warn otherwise.
- Confidence: confirmed (config acceptance and Hello content read); spec 06 §6.1 (D174), §6.8 (D140).

---

## Low

### L1. No database schema version; incompatible/corrupt data surfaces only as "corrupt stored block" with no recovery path
- Where: `kd-storage/src/lib.rs:67-91, 137-177` (no version key; META keys are only `base`, `history_done`, `snap_download`,
  `stmts/<id>`); `node.rs:368-458`.
- Scenario: a later release changes an encoding (boundary record, `BlockMeta`, `own_txs`, statements) or a parameter
  (e.g. testnet `epoch_len`) without a new genesis: the old database is either rejected with the generic
  `NodeError::Corrupt` (e.g. `from_boundary` "boundary is not the last block of an epoch" is mapped to `Corrupt`,
  `boundary.rs:206-209`) or, where an old encoding happens to decode, read with the wrong meaning. There is no
  `--reindex`/fall-back-to-genesis option, so the operator's only remedy is deleting `node.db` (and with it the kept own
  transactions). Detection of real corruption is otherwise good (σ / state-root checks in `from_boundary` and in replay).
- Fix: store `db_version` + network/params hash in `META` at creation, refuse with a precise message on mismatch, provide
  a reindex/rebuild path.
- Confidence: confirmed.

### L2. Invalid-block knowledge is not persistent; stored side branches are not reloaded
- Where: `node.rs:842-855`, `history.rs:347-354` write `STATUS_INVALID`; nothing reads `BLOCK_META` (`grep` finds no
  `.meta(` read in kd-node); `node.rs:460-484` loads only the main chain; `tree.mark_invalid` is in memory only
  (`node.rs:1798, 1853`, `tailproofs.rs:308`, `history.rs:317, 336`).
- Scenario: after a restart the node forgets which blocks it found invalid (and which branch it refused as a deep reorg);
  peers that still offer them make it download and fully re-validate them again (proof verification under the node lock).
  After `history_failed` (base dropped), peers keep offering the chain containing the invalid block. Costs PoW for the
  attacker, so only low.
- Fix: read `BLOCK_META.status == STATUS_INVALID` in `submit_block_with`/header acceptance; or persist an invalid-id set.
- Confidence: confirmed.

### L3. `rebuild_to` clones the whole `ChainState` once per removed block
- Where: `node.rs:934-945` (`std::mem::replace(&mut self.state, old.clone())` inside `for (_, id) in &above`).
- Scenario: `rebuild_to` (reached from `reorg_to_best` when undo records are missing, `tail_block_invalid`,
  `history_check_tail`) can remove up to `undo_horizon` (1440) blocks; each iteration clones the full state including the
  nullifier tree (O(all nullifiers ever)). With a large nullifier set this is minutes of CPU and ~3× state memory while the
  node lock is held, even for blocks without epoch proofs. Only epoch-proof-carrying bodies need the statement.
- Fix: collect statements from `old` without swapping (pass `&old` to a free function), only for bodies with
  `epoch_proofs`.
- Confidence: confirmed (code); magnitude plausible.

### L4. Redundant proof verification under the node lock
- Where: `node.rs:1907` (`after_tip_change` resubmits every transaction of disconnected blocks with `submit_tx` → full proof
  verification under the lock); `node.rs:1567-1575` (`connect` with `Validation::Full` re-verifies the proofs of
  transactions already verified for the mempool with the same `wtxid` and statement).
- Scenario: a 1-block reorg of a full block costs ≈ 100 × 15 ms ≈ 1.5 s extra under the node lock; deeper reorgs scale
  linearly; P2P and RPC stall meanwhile. Not a correctness issue.
- Fix: keep a (wtxid, statement) → verified cache (the mempool entries and `recent` already hold this) and skip
  re-verification when the statement is unchanged.
- Confidence: confirmed (code); timing from docs/benchmarks.md.

### L5. Pruning bookkeeping is in memory only: each start re-prunes the whole history
- Where: `node.rs:978-1056` (`pruned_epochs`, `pruned_proofs` start empty); `main.rs:276` (`set_pruning(!archive)` at start).
- Scenario: at every start `prune_witnesses` opens and commits (fsync) one write transaction per claimed epoch since genesis
  and `prune_proofs` reads, decodes and re-encodes the body of every claiming block since genesis (one fsync'd commit each).
  Startup time grows linearly with chain age, under no lock but before the node serves anything. Same after every
  `rebuild_to` (`node.rs:956-960` clears `pruned_epochs`).
- Fix: persist the highest pruned epoch / claim height in `META`.
- Confidence: confirmed.

### L6. `HISTORY` replay progress is not persisted
- Where: `history.rs:61-69` (`open`: `state: None`), `history.rs:177-196` (replay restarts at genesis).
- Scenario: a snapshot-synced node restarted before the replay reached the base replays every body from genesis again
  (rewriting `tx_index`/`σ_h`, idempotent) — O(base) work per restart.
- Fix: persist the replay height plus a replay boundary state, or replay from the newest stored boundary at or below it.
- Confidence: confirmed.

### L7. The tail check after the `HISTORY` replay can be skipped permanently
- Where: `history.rs:247-275` (META_DONE committed, then `history_check_tail` runs in memory); `history.rs:281-324`.
- Scenario: a crash/kill between the commit at `history.rs:270` and the end of `history_check_tail`, or any error returned
  by it, leaves `history_done = [1]`; after restart `History::open` reports done and the tail blocks above the base that
  claimed epochs with a wrong `n_i` (05 §5.10 step 4, D93) are never re-checked if they lie below the restart boundary
  (blocks above it are re-checked by the replay, since boundary records now carry the leaf counts).
- Fix: run the tail check at startup when `history_done` and a base exist, or commit META_DONE after it.
- Confidence: plausible (narrow window).

### L8. Local privacy of the data directory: `node.db` world-readable, own transactions in plaintext, own txids in logs
- Where: `main.rs:228-237` (`create_dir_all` and redb file creation use the process umask: typically 0755 / 0644);
  `kd-storage/src/lib.rs:79-81, 319-331` (`own_txs` keeps tx + witness of every own transaction until deeply mined;
  redb does not scrub freed pages, so deleted entries remain recoverable from the file); `main.rs:312-321`
  (`own transaction <txid> submitted again` at INFO), `rpc.rs:834`.
- Scenario: another local user, a backup system or a log collector learns which transactions this node originated —
  the information Dandelion++ (06 §6.3) and `--tx-proxy-only` protect on the network. The RPC key files are 0600, but
  the node-identifying own-tx history is not.
- Fix: create the datadir with 0700 (`DirBuilder::mode`), log own txids at debug level only.
- Confidence: confirmed.

### L9. `own_txs` grows within a run and is scanned on every block
- Where: `rpc.rs:829-835` (every admitted `send_raw_transaction`, also from public RPC clients, is remembered);
  `node.rs:1607-1620` (each `connect` iterates all own txids and looks up each); entries are removed only when mined
  `undo_horizon` deep or rejected at the next start (`main.rs:294-324`).
- Scenario: own transactions that leave the pools without being mined (evicted by higher tiers, replaced, dropped after a
  reorg) stay in `own_txs` until a restart and are not re-broadcast before it; on a public-RPC node the table grows with
  client submissions and adds O(n) reads to every block connection.
- Fix: drop entries whose nullifiers are spent by another transaction or that left both pools; cap the table.
- Confidence: confirmed.

### L10. `rebuild_to` silently skips storage errors
- Where: `node.rs:896-901` (`rd.main_at(h).ok().flatten()`), `node.rs:916-925` (`if let Ok(..) = self.load_block(id)` —
  on failure the block's `tx_index` and `epoch_proofs` rows are not removed), `history.rs:345` similar.
- Scenario: a transient read error or a body that fails to decode leaves `main_chain` entries above the rebuilt height or
  stale `tx_index` rows; a stale `tx_index` makes `kept_own_txs` treat an own transaction as mined (never resubmitted) and
  RPC report a wrong location.
- Fix: propagate the errors (abort the batch).
- Confidence: confirmed (code), occurrence requires I/O/decode failure.

### L11. Key-file handling edge cases
- Where: `main.rs:193-199` (`--rotate-rpc-key` does not open the DB, so it works while the node runs, contrary to
  06 §6.11 "run while the node is stopped"); `kd-tls/src/server.rs:204-235` (tmp + rename without fsync of the directory;
  `path.exists()` check then `rename`, so two simultaneous first starts can overwrite each other's new key).
- Scenario: rotating while running — the running node keeps serving the old key while operators publish the new
  fingerprint; after a power loss right after creation the key may be gone and a new fingerprint appears at the next
  start (wallets then refuse — safe failure, but confusing).
- Fix: take the datadir lock (open the DB or a lock file) in the key commands; fsync the directory after rename; use
  `link`/`renameat2(RENAME_NOREPLACE)` for create.
- Confidence: confirmed.

### L12. Other unbounded per-height storage
- Where: `node.rs:1624` (`stmts/<block id>` in META for every connected block, never deleted — not on disconnect, not by
  `--state-only`'s `move_base`, `node.rs:1058-1100`, which also keeps `tx_index` rows pointing to deleted bodies);
  `node.rs:1585-1593` + `node.rs:1751-1777` (while claims stall, every boundary from the highest claimed one on is kept
  and every connected block writes one `nf_next_log` row per kept boundary per touched leaf).
- Scenario: disk growth and write amplification proportional to (#kept boundaries × nullifiers per block) during an
  aggregation stall; statements kept forever even on state-only nodes.
- Confidence: confirmed.

---

## Quality

- **Q1. Defaults:** `--network` defaults to `devnet` and `--datadir` to the relative `./krado-data` (`config.rs:112-116`):
  a service started from another working directory silently gets a new, empty data directory; a release binary started
  without flags joins devnet. Consider mainnet (or a required flag) and an absolute per-user default.
- **Q2. Shutdown:** after the first SIGINT/SIGTERM the tokio handlers stay installed, so a second Ctrl-C does nothing; there is
  no shutdown timeout (`main.rs:421-439`); `MinerHandle::stop` waits for a running RandomX dataset build (`pow.rs:85-95`,
  tens of seconds). Data safety is fine (every commit is durable), only usability.
- **Q3. Dead schema:** tables `undo`, `nullifiers`, `note_roots`, `frontiers` and their methods (`put_undo`,
  `insert_nullifier` with its double-spend guard, `put_note_root`, …) are never used by the node (`kd-storage/src/lib.rs:70-75,
  242-305`); the doc comment of `insert_nullifier` suggests a protection that does not exist in practice.
- **Q4. Weak startup consistency checks:** `load_main_chain` (`node.rs:460-484`) does not check `block_id(header) == id` or
  `header.height == h`; `check_state_mirror` (`node.rs:575-605`) compares only the leaf count and the last leaf. Real
  inconsistencies are caught later by σ/state-root checks when the restart point is a boundary, but not on a restart from
  genesis (then a wrong mirror would be served to snapshot clients, which reject it).
- **Q5. PoW hashing serialisation:** `RandomxVerifier::cache` (`pow.rs:29-40`) builds a 256 MiB cache while holding the
  cache mutex, serialising every PoW check behind it; `connect` recomputes the PoW hash of each block under the node lock
  (`node.rs:1545-1548`) although `submit_block_with` just checked it.
- **Q6. Memory growth with height:** every main-chain header is kept in `headers` + `HeaderTree` (≈ 0.5 KB/block,
  ≈ 130 MB/year at 2-minute blocks); side-branch headers are never dropped in memory; `HeaderTree::mark_invalid` scans
  all nodes.

---

## Checked and found correct

- **Atomicity of block connect/disconnect:** each `connect` writes main-chain index, σ_h, nullifier-leaf and queue mirror,
  `nf_next_log`, `tx_index`, epoch proofs, statements, meta and the boundary record in one redb write transaction; on
  commit failure the in-memory state is undone (`node.rs:1576-1641`). `disconnect` commits first and then undoes memory
  (`node.rs:1693-1724`). `rebuild_to`, `commit_snapshot`, `history_failed`, `move_base` are one batch each and restore
  the old in-memory state on failure.
- **Durability / crash safety:** redb 4.3.0 defaults to `Durability::Immediate` (fsync per commit) and is crash-safe;
  every multi-key update is a single transaction. A crash in the middle of a multi-block reorganisation leaves a contiguous
  main chain that is a prefix of one valid chain; restart rebuilds from it and resyncs.
- **Two instances:** redb takes an exclusive file lock (`DatabaseAlreadyOpen`), so a second `kradod` on the same
  datadir/network fails at `Store::open`.
- **Startup recovery:** state rebuilt from the newest boundary ≥ `undo_horizon` deep (undo records cover the horizon), the
  boundary state is verified against σ and the header `state_root` (`state/snapshot.rs:66-140`), replayed blocks are checked
  against their `state_root`; genesis mismatch detected (`node.rs:398-400`, `main.rs:260-265`); boundary pruning always keeps
  a deep-enough restart boundary and the base.
- **`nf_next_log` correctness across disconnects/rebuilds** (the first logged value after `b` is invariant; logs of a
  disconnected boundary are deleted with it).
- **Epoch-proof pruning vs reorgs:** `prune_depth (1440) ≥ undo_horizon (1440)`; a block whose proofs were pruned is never
  re-connected with `Validation::Full`; replay uses `WithoutWitnesses`, which tolerates missing proofs.
- **Snapshot download / install:** chunks kept per download key, cleared on install in the same batch; install verifies the
  chain proof, chunk roots, leaves, frontier, queue, σ window before one atomic commit.
- **Mempool:** cheap checks (canonical encoding, statement, anchor, spent/duplicate nullifiers, witness form and size, pool
  policy incl. duplicate/conflict/replace-by-tier/rate limit/eviction plan) all run before the proof
  (`node.rs:1927-1980`); re-checked after verification (`commit_tx`); capacity by nominal weight (`20·Z`, stem `4·Z`), eviction
  only of strictly lower tiers, newest first (06 §6.3, D99); one tx per nullifier; `remove_entry` keeps indices consistent;
  after every tip change both pools drop entries whose statement changed (covers anchor expiry and reorgs) or whose
  nullifiers are spent; mined txs and conflicts removed from both pools; returned txs of disconnected blocks re-admitted;
  stem transactions are excluded from templates and `get_mempool`; `last_replace` is garbage-collected.
- **Block template:** epoch proofs only in claim order, deep enough, with a re-checked statement and weight budget; tx
  selection by tier/age under `min(max_block_weight, M_S) − reserve`, epoch leaf limit, statement re-check; coinbase/payees,
  weight fixed point and `state_root` by `assemble_block_with`; failing txs dropped and retried; timestamp ≥ MTP+1 and the
  miner waits instead of mining ahead of FTL; template/seed/target taken under one lock.
- **Miner lifecycle:** stale flag on tip change and every 10 s; `solve` stops on stale/stop; `stop()` joins the thread;
  dataset replaced per seed under its own lock.
- **Config:** RPC loopback by default, non-loopback needs `--rpc-allow-public` and is TLS-only with a warning; mock proofs
  refused outside devnet; genesis overrides devnet-only; `--tor-only` needs a proxy and a loopback/unset `--p2p-bind`;
  `--rpc-onion-bind` must be loopback; RPC key files 0600, written atomically, malformed keys refused.
- **Panics:** no `unwrap`/`expect` on I/O or DB results in non-test node/storage code; the only indexing (`mempool.rs:223,237`,
  `chain.rs:129`) relies on maintained invariants.
