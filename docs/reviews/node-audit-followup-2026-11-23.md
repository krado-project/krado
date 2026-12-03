# Node audit follow-up: storage Q5 and Q6

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Initial read-only investigation on 2026-11-23 at `historical-commit-067`
(branch `audit-q5-q6`). Original findings: `node-audit-2026-11-15/storage.md`,
**Quality Q5** and **Quality Q6**. This note supplies the missing dispositions for
register item N12; it does not claim that the remaining implementation work is accepted
by the owner or completed. No Cargo builds, RandomX benchmarks or runtime RandomX measurements were run locally.
The later Q5 implementation and lightweight coordinator tests are recorded below.

## Baseline findings and dispositions

The table describes the audited baseline; applied fixes and their validation status follow.

| Original claim | Current evidence | Disposition |
|---|---|---|
| Q5: a RandomX cache is initialized under the cache mutex | `crates/kd-node/src/pow.rs:29`: `cache` takes `self.caches`, calls `Cache::new(seed)` before releasing that mutex, then publishes/evicts entries. Existing-seed hits acquire the same mutex. | Confirmed, still present. A cold-seed allocation/initialization stalls unrelated hot-seed checks. Duration is not remeasured here. |
| Q5: `connect` hashes a block whose PoW submission already checked | `node.rs:1975` checks the prepared `PowJob`; only after success does submission store the block and insert its header. `node.rs:2027` loads that block in `connect`, derives its seed and hashes its encoded header again at line 2034. | Confirmed, still present. Direct submission of a new winning block computes PoW twice under the node lock. |
| Q6: all main-chain headers remain resident | `NodeCore` has both `headers: HashMap<BlockId, Header>` and `HeaderTree` (`node.rs:390`), and `load_main_chain` loads every main-chain header (`node.rs:581`). No runtime main-chain eviction exists. | Header retention is required by the current spec. Keeping every header resident in these indexes is the current implementation, not an independently recorded owner acceptance of unbounded RAM growth. |
| Q6: side-branch headers are never dropped | Live submission inserts into the same two indexes (`node.rs:2019`). `sweep_side_blocks` deletes old non-main-chain storage records and statements (`node.rs:1469`) without removing entries from either in-memory index. | Confirmed for the live `NodeCore`. Disk cleanup does not close this memory residual. It accumulates during a process lifetime; restarting loads only the main chain. |
| Q6: `mark_invalid` scans every node | `chain.rs:187` walks the marked block's descendants through `children`. It returns immediately if the current best tip is still eligible. If the best tip was invalidated/refused, `recompute_best` (`chain.rs:209`) scans the whole map. | Partly overstated in the original wording: no full-map scan for an unrelated invalid side branch, but a full scan remains when replacing an ineligible best tip. |
| Q6: snapshot header sync has unbounded side branches | `HeaderSync` is a separate structure. `headersync.rs:130` evicts whole low-work side branches when the time-derived limit is reached. | Already bounded by `historical-commit-028` (D179). This does not bound the live `NodeCore` indexes. |

## Later fixes and their actual scope

- `historical-commit-028` made a local RandomX allocation failure `PowUnavailable`, recovered a
  poisoned cache mutex, made first-seen fork tie breaking deterministic, distinguished
  refused deep reorganizations from invalidity, and bounded the snapshot header-sync
  tree. It did not move cache construction outside the cache mutex and did not remove
  the PoW call in `connect`.
- `historical-commit-041` added the stored-block height index and bounded side-block disk cleanup
  (storage M2), plus schema/lifecycle fixes. `sweep_side_blocks` still leaves live header
  indexes intact. This is an important distinction between the medium disk finding and
  quality Q6's process-memory finding.
- The existing descendants index predates `historical-commit-028`; the early return from invalidation
  when the best tip stays valid predates it as well. `historical-commit-028` extended that logic to
  refused branches and fixed deterministic tie breaking. It should not be credited as
  eliminating the remaining whole-map fallback.
- D200 (`historical-commit-067`) reconstructs missing snapshots and reacquires the latest missing chain
  proof after claim rollback. It does not change RandomX verification or header-index
  retention and therefore does not dispose of Q5/Q6.

## PoW call sites and trust boundaries

The exact header, parent-derived target and seed matter; a Boolean supplied by a remote
peer is never evidence of valid PoW.

1. `NodeCore::header_jobs_with` prepares jobs from checked linkage, header economics,
   timestamps and branch ancestry. `PowJob::check` (`node.rs:253`) performs the hash and
   target comparison.
2. Network header checks use `net::util::check_pow` off the node lock
   (`net/util.rs:97`, invoked by `net/manager.rs:2780` and snapshot sync). These results
   populate bounded download/header-sync structures, not an authenticated PoW token that
   `NodeCore::submit_block_with` consumes.
3. RPC `submit_block` prepares/checks PoW off the lock (`rpc.rs:1143`) and then calls
   ordinary submission. Its comment explicitly says submission checks the job again.
   For a new winning RPC block this can mean three hashes: the RPC pre-check, submission
   and `connect`. This count is a control-flow result, not a timing measurement.
4. `submit_block_with` does its own successful PoW check before body storage/header
   insertion. A stored side block may connect later during a reorganization. The same
   `connect` path also reconnects blocks after a failed reorganization.
5. Startup loads the stored main-chain headers after index/encoding checks, and rebuilds
   state through the existing trusted-replay path. Installed snapshot headers have a
   separate verification/installation path. Blindly replacing the live `connect` hash
   with `POW_CHECKED` would obscure these distinct provenance rules; this note does not
   authorize that shortcut.

The existing `reorg.rs` tests `failed_multi_block_reorg_rolls_back_and_takes_the_next_best_branch`
and `an_unavailable_hasher_is_not_invalidity` inject failure on specific hash-call numbers,
including the second hash of a submitted block. Any deduplication must preserve the intended
local-failure/non-invalidity semantics and adjust those tests to target an actual remaining
hash operation, rather than retaining assumptions about redundant call counts.

## Header retention and fork-policy constraints

- Spec 06 section 6.9's roles table says that every node keeps **all headers**; 05 section
  5.10 explicitly retains headers on state-only nodes. Header-derived economics, history
  replay, RandomX seed ancestry, locators and snapshot proofs use old headers. Removing
  main-chain history from disk is outside this implementation follow-up.
- Spec 06 section 6.8 bounds per-peer lower-work headers, the block download queue and
  the separate far-behind header-sync tree. Those bounds are already implemented and
  do not imply a bound on live accepted side headers accumulated over many peers/tips.
- Spec 05 section 5.10's deep-reorganization refusal is local policy, not invalidity.
  A cleanup must preserve that distinction, the cumulative-work rule and first-seen ties.
- The existing body/header disk sweep removes non-main-chain records only when
  `height + undo_horizon < tip`. A corresponding RAM cleanup cannot blindly remove an
  old ancestor still referenced by a younger retained side header: seed lookup,
  `HeaderTree::path`, and branch economics walk that ancestry.
- No owner-decision record was found that specifically accepts keeping stale side
  headers forever or a whole-chain scan on invalidating the best tip. These residuals
  must not be silently relabeled accepted.

## Implementation follow-up

### Q5 cache initialization: applied, full gates pending

Add a separate cache-build mutex. A cache hit takes only the cache-list mutex. A miss
releases that list lock, takes the build mutex, checks the list again, constructs the
cache with the list unlocked, then publishes it under the list lock. Keep the existing
two cache slots, FIFO eviction and `PowUnavailable` errors. Cold builds remain serialized
so a burst of missing seeds cannot initiate unbounded simultaneous 256 MiB allocations;
hot-seed lookups can proceed while a new seed is built. Never acquire the build mutex while
holding the cache-list mutex.

Tests should coordinate threads with channels/barriers to prove that an initialized hot
key can be read during a blocked cold build, that concurrent misses for one seed publish
one cache, and that failed initialization is retryable without damaging existing entries.
A small generic cache coordinator can exercise these scheduling properties without real
RandomX allocations; the existing RandomX solution/verifier test continues to check the
production backend. The root agent verified this plan before production edits.

Implemented in `crates/kd-node/src/pow/cache.rs` as the private generic `KeyedCache<T>`;
`RandomxVerifier::cache` uses it for actual RandomX caches. Completed cache hits only take
the short entries lock. The separate build mutex remains held across construction, with
a second entries check after taking it. Both mutexes recover poisoning; a failed constructor
publishes nothing and leaves old caches intact. Slots and FIFO policy are unchanged.

### Q5 duplicate hashing: actual-result memo applied, full gates pending

`RandomxVerifier::pow_hash` now memoizes only successfully computed `[u8; 32]` outputs of
`Vm::pow`. Keys are the exact 32-byte seed plus an owned copy of the exact input blob.
The private FIFO holds at most 64 entries and only memoizes blobs of at most 1024 bytes;
these are local optimization bounds, not protocol limits. Larger inputs still compute
normally. Failures are never stored. The entries mutex is released before cache creation,
VM construction and hashing. Concurrent result misses may duplicate work; publishing
checks again to avoid duplicate entries. Entries are complete immutable values and the
memo lock recovers poisoning.

No Boolean validity, target, peer assertion, or caller-provided hash enters this cache.
Every caller still performs its original target, seed, economic and header checks; the
`PowHasher` API, `PowJob`, submission and `connect` are unchanged. In particular this is
not a `POW_CHECKED` shortcut. Repeated checks of the same successful calculation reuse its
actual output; a different seed or any different byte in the blob misses. A failed local
calculation remains retryable. Existing `FlakyPow` tests still observe exactly their
original trait-call semantics because memoization is internal to `RandomxVerifier`.

The daemon constructs one `RandomxVerifier` in `NodeCore::open` (`main.rs:359`);
`NodeCore::pow_handle` returns `Arc::clone(&self.pow)` (`node.rs:778`), the network takes
that handle (`net/mod.rs:1170`), and RPC pre-checks take the same handle (`rpc.rs:1148`).
Thus ordinary RPC/header/submission/connection paths share the memoized backend without
passing new trust tokens between them. The existing real RandomX miner-solution test is
extended to check repeat-call output equality; it remains a server-side gate.

Six dependency-free coordinator unit tests passed through a standalone `rustc --test`
harness using the production helper module, with no RandomX allocation or Cargo build:

- A hot cache is available while a cold constructor is deliberately blocked; cold builds
  hold the separate builder mutex.
- Eight simultaneous same-key misses initialize once; two-entry FIFO eviction is checked.
- Failed construction is retryable; poisoned list/build locks recover old complete values.
- Hash-result hits are bound to the exact seed and blob; failure does not poison later retry.
- Result FIFO length and input-size bounds hold; oversize inputs bypass memoization.
- The result mutex is not held while computing a miss.

Local `cargo-fmt --check` and `git diff --check` pass. Workspace clippy, full gates and
native RandomX tests must still be run on the build server; no success for those is
claimed here.

### Q6 memory and best-tip scans: reviewed implementation plan

An in-memory eviction must remove only a whole disposable side subtree or safely release
unreferenced nodes while preserving every retained descendant's ancestry. Integrating it
with the existing horizon-based disk sweep avoids inventing a new retention parameter,
but still needs a bounded work queue/index; a per-block full-tree traversal would merely
replace one growth problem with another.

A separate eligible-tip priority index could avoid `recompute_best`'s whole-map scan while
preserving greatest work and first-seen ties. Such an index must update correctly for
insertion, descendant invalidation/refusal and side-subtree eviction. Its additional memory
cost and consistency tests need review. A smaller disk-backed main-header cache is another
independent architectural option; it should not be conflated with pruning protocol data.

Invariants of the reviewed Q6 implementation:

1. Maintain a physical-leaf height index in `HeaderTree`. Insertions remove the parent
   from that index and insert the child. Removing a leaf makes its childless parent a
   leaf, so old side branches can be peeled without a new full-tree scan.
2. The live cleanup uses the same strict predicate as the disk sweep:
   `height + undo_horizon < tip`. It excludes every main-chain header and the current
   selected best tip. It only removes physical leaves, preserving all ancestry required
   by any retained younger descendant. Apply the existing `SWEEP_STEP` work budget;
   do not introduce another retention window or permit more reorganizations.
3. Remove each released id from both live `NodeCore.headers` and `HeaderTree`; remove
   the parent/child edge and candidate-index entry in the same in-memory operation.
   Disk sweep may already have removed an ancestor's body, while the header remains
   necessary to a younger descendant; leaf peeling must allow that skeleton to remain.
4. A `BTreeSet` of eligible nodes, ordered by cumulative work and reverse insertion
   sequence, can replace the conditional whole-map best-tip scan. Keep it synchronized
   on insertion, invalidation, refusal and removal. Marking touches descendants and
   their ordered-index entries only; choosing best takes the last set entry, with the
   original genesis fallback if the set is empty. The straightforward all-eligible-node
   index costs additional memory proportional to chain height; a smaller frontier-only
   index is possible but requires more parent/eligible-child bookkeeping.
5. Preserve the exact greatest-work/first-seen rule, refused versus invalid distinction,
   main-chain retention and every younger branch's seed/economic/header ancestry.
   Do not let forgetting an expired side parent turn legitimate stale announcements
   into new peer penalties. The latter is a call-site behavior that must be checked
   before adopting live-header eviction; no such change is silently authorized here.
6. Tests should compare the indexed best selection with a full-scan reference after
   insertions/invalidations/refusals/evictions, cover equal work and unknown ids, and
   prove that an old side ancestor survives until its last retained descendant can be
   removed, while long main history always remains available.

Q5 and Q6 were confirmed at the audited baseline; their implementation fixes below await
full gates. Required main-chain header retention and its resident/index memory growth are
recorded separately, without inferring owner acceptance of that RAM cost.

## Q6 implementation plan approved by the root agent

The root agent authorized implementation of the Q6 data-structure/GC invariants. The
owner separately approved the broader old-unknown-parent scoring exception as D201 on
2026-11-23. Protecting the current
main tip, the selected best tip and genesis while deleting physical leaves automatically
protects every main-chain ancestor; no per-sweep walk of the main chain is needed. The
leaf index is ordered by height. Newly childless parents reenter it. Child sets support
expected constant-time edge removal without a scan of many siblings. Disk rows and released live
headers share the existing `SWEEP_STEP` budget, and use the same strict horizon cutoff.

The eligible ordering includes every eligible node, not only physical tips: zero-work
synthetic children can tie their parent, so a leaf-only candidate set would alter the
public `HeaderTree` API's existing first-seen rule. The key is cumulative work, reversed
insertion sequence and id. No candidate scan is needed when the selected best is marked
invalid or refused. The extra set entry per eligible main header is an explicit memory
cost; it does not eliminate the required main-header history or claim owner acceptance of
its resident growth.

An expired side header can become unknown after collection. Before applying the existing
"headers do not connect" penalty, an unattached batch whose first new header claims a
parent strictly below `tip - undo_horizon` must instead be ignored under the existing
local deep-fork refusal. A young unknown parent remains an ordinary nonconnecting header.
The same age distinction must apply to direct core submission/header-check APIs; no old
unknown branch is marked invalid or allowed to reorganize deeper than before. This is an
implementation consequence of the authorized garbage collection, not a new retention
window or a weakening of any accepted header's checks.


## Q6 implementation and owner decision D201

The candidate and physical-leaf indexes, leaf peeling, synchronized live-header removal
and fair sweep scheduling are implemented in this worktree. At a stable selected-best tip,
live-header collection gets the first half of the existing work budget, disk collection
gets the remainder (including unused live-header work), and live headers can reuse unused
disk work. Thus neither phase can monopolize all 256 indexed items while both are backlogged.
During a multi-block reorganization live-header collection is deferred until the selected
best is fully connected: a later connection failure may still need the original tip's
headers for restoration. Disk retention itself is unchanged.

The owner explicitly approved the age-based exception as D201 on 2026-11-23: old unknown
parents are ignored/refused without penalty when their declared parent height is strictly
below the existing horizon; ordinary young unknown parents keep their previous handling.
This also covers previously unseen old unknown parents, rather than only a bounded set of
remembered evictions. It is now recorded in spec 06 section 6.8 and the decision log.
No header is accepted on the strength of this classification, no old branch is marked
invalid and no new retention parameter is introduced. Accepted branches still undergo
all of their original verification. The core returns the existing local `DeepReorg`
refusal for such unknown old parents; the network's unattached-batch path adds no score.

Tests authored for compatible server execution include 1500 deterministic operations
compared against an independent scan-based reference (insert, invalid/refused propagation,
leaf collection and snapshot-side eviction), index membership checks, zero/saturated-work
first-seen cases, protected current-main/best tips and younger-descendant ancestry. The
existing disk-collection regression also checks live-index removal, all main-header
retention, old-parent refusal without invalidity, and young unknown-parent behavior.
An actual TLS peer regression sends a solicited batch with a previously unseen old parent,
uses a subsequent manager-handled `GetPeers` reply as a processing barrier, checks zero
points/no header acceptance, then checks that a young unknown parent still costs 20 points.
A tiny standalone compilation using old cached dependencies was attempted but rejected
because local rustc is 1.99 and those artifacts were built with 1.96.1. They were not
rebuilt. No Q6 test success is claimed until the build-server run.

The eligible-set key adds one `U256`, one `u64` sequence and one 32-byte id per eligible
header, plus B-tree allocation overhead. The leaf set holds a height/id pair per physical
leaf; child-edge hash sets also have allocation overhead. Main-chain headers still grow
with chain height (262800 blocks per 365 days at the target interval), as do their ordered
index entries. A side chain with a retained young descendant deliberately keeps all its
older header ancestors. This change collects expired side trees with bounded work; it is
not a global cap on all live header memory. A disk-backed main-header cache or a smaller
frontier candidate index remains independent architectural work, not owner acceptance of
resident growth.


### D201 snapshot-consistency review fix

The initial scoring implementation used the manager's cached tip with freshly observed
core header presence. Review found a strict-boundary race: with horizon 100 and a cached
tip of 200, a core at 201 has legitimately collected parent 100, but header 101 would be
misclassified as young. The manager now captures the core tip height in the same node-lock
snapshot as known/stored header observations. The subsequent cumulative-work lookup also
captures its own core tip, so collection between those two awaits cannot reintroduce mixed
facts. Scoring uses the height paired with the latest parent-presence observation, never
the manager's cached tip. Later collection is handled by the normal fresh core checks and
local deep-fork refusal. A deterministic unit regression covers the exact 200/201 boundary
and the adjacent young-parent case, without sleeps or scheduling assumptions.

### Remaining resident-header architecture (read-only investigation)

A [separate design brief](../design/main-header-memory.md) records the required next wave;
it is not implemented and does not close N12. Durable cumulative-work metadata currently
contains zero placeholders in node write paths; it cannot replace the live tree without
reconstruction/migration. Disk side-block collection can delete old header records while
younger descendants keep those ancestors only in RAM. Whole-prefix vectors in economics,
manifests and snapshot header staging also need streaming, so a decoded-header cache alone
would leave height-dependent resident or peak memory. Any compact frontier must preserve
below-base within-horizon resync and older invalid-history/checkpoint/tail-proof correction.
No new retention/consensus rule or acceptance of resident growth is inferred from this brief.

### Coordinator server validation (2026-11-23)

On source tree `historical-tree-076` (base `historical-commit-067`), Rust 1.96.1:
whole-workspace all-target Clippy passed with `-D warnings`; all 130 node library tests
passed (1.56 s), all 24 `node` integration tests passed (1.65 s), and the solicited real-TLS
old/young unknown-parent scoring regression passed (1 test, 0.57 s). These include the
cache concurrency/error cases, actual light-miner solution verification, indexed-tree
reference model and disk/live-header collection checks.
Library log (private execution transcript omitted; commands and result limitations retained here),
integration log (private execution transcript omitted; commands and result limitations retained here),
TLS log (private execution transcript omitted; commands and result limitations retained here).
The ignored E2E target compiled; this is not a completed real E2E rerun. The full gates
and remaining resident-memory architecture above are separate from these focused results.
