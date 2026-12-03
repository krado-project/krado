# Main-chain header RAM: design and implementation status

Date: 2026-11-23. Sources inspected: the Q5/Q6 validation draft based on `historical-commit-067`,
including its reviewed candidate/leaf indexes and D201 fix.
The original investigation below records the 2026-11-23 resident baseline and proposed
stages. Streaming-prefix implementation passed the fd68 full gates; owned fallible
main-header reads and decoded-main suffix retention passed QC5 full root+wallet on
2026-11-24, as recorded below. These advance design Stage 1 only. The production full
HeaderTree remains authoritative and O(H); durable/frontier candidates and snapshot staging
are not activated by that result. No consensus rule, retention parameter or owner decision
changed. N12 remains OPEN.

## Outcome

A decoded-header cache alone does not bound main-chain header RAM. The node also keeps a
`HeaderTree::Node`, child-set entry and eligible-order entry for every main header. Several
restart/manifest/snapshot paths allocate an additional whole prefix. A complete solution
needs owned/fallible disk-backed header access, streaming historical consumers and a
compact live fork frontier. The latter must preserve old-history invalidation and branch
ancestry, not merely ordinary reorganizations within the undo horizon.

Keeping all main-chain headers **on disk** is required by spec 05 section 5.10 and the
roles table in spec 06 section 6.9. The spec does not require every decoded header and all
of its derived indexes to stay resident. This distinction is not owner acceptance of the
existing resident growth.

## Verified resident structures at the original baseline

Let `H` be main-chain height, `R` the existing undo horizon, `B` retained side-header
ancestry, `E` completed epochs and `W` the existing economic rolling windows.

- `NodeCore.headers: HashMap<BlockId, Header>` and `NodeCore.tree` retain every main header.
  `load_main_chain` in `node.rs` inserts the whole stored main chain at startup.
- `HeaderTree` stores `Node` values, child sets and an ordered eligible entry for every
  eligible node. Its physical-leaf index is normally small on a straight main chain;
  its eligible index is still `O(H + B)`. Main-chain garbage collection is not implemented.
- A candidate key contains a `U256`, a `u64` first-seen sequence and a 32-byte id, plus
  B-tree allocation overhead. Child sets and the two hash maps have their own overhead.
  No actual heap-size or RSS measurement was performed in this investigation.
- At a two-minute target interval, a 365-day year adds 262800 main headers and associated
  resident entries. This is a block-count calculation, not a measured RAM estimate.
- Recent Q6 collection reclaims expired **side leaves**, retaining ancestors needed by
  younger descendants. It does not globally cap live ancestry, and it does not collect
  main-chain headers.
- `Econ.epochs` in `kd-consensus/src/econ.rs` keeps two proof digests for every completed
  epoch (96 payload bytes per epoch). `ChainState.leaf_counts` keeps an entry per completed
  epoch, and node claim-height bookkeeping also grows per epoch. These are separate,
  smaller `O(E)` residuals, not fixed-size structures. The nullifier tree is required
  consensus state and is outside this header-index design.

## Original baseline consumers and complexity

| Consumer | Current dependence | Consequence for a disk-backed design |
|---|---|---|
| `NodeCore::header`, `has_block`, `is_main`, `cumulative_work` (`node.rs`) | Borrowed `&Header`/membership from resident maps; work from `HeaderTree` | Cache misses must distinguish unknown ids from local I/O/corruption. Change lookup boundaries to owned/fallible results rather than making a miss look unknown. |
| `load_main_chain` (`node.rs`) | Reads and inserts all `H` headers, deriving cumulative work; checks stored ids/heights | Startup can stream the prefix and retain a derived frontier, but must preserve those consistency checks. |
| `locator`, `main_id_at` (`node.rs`) | Already use the stored height-to-id index | Exponential locators do not require all decoded historical headers. Their bounded lookups can remain on disk. |
| `headers_after`, `block_data`, `state_fields` (`node.rs`, `node/boundary.rs`) | Old ids/heights currently resolve through the resident header map | Serve bounded batches through one coherent storage read snapshot; do not reopen a transaction for every field or silently hide a read error. |
| `seed_id`, `checkpoint_check`, `header_jobs_with`, `econ_at` (`node.rs`) | Header ancestry, target derivation, MTP predecessors, checkpoint/fork membership, branch economics | A missing resident prefix must not become an unknown parent or an invalid branch. Use verified main-prefix anchors and disk fallback. |
| `HeaderTree::ancestor`, `path`, marking/candidate selection (`chain.rs`) | A complete parent graph rooted at genesis | A compact frontier is a graph change, not just header-value eviction. Accepted reorg paths and old-history invalidation require explicit handling. |
| `main_header_state`, `header_state` (`node/boundary.rs`) | Materialize `Vec<Header>` for heights `0..=b`, then derive economics and retain only recent undo | Replace the prefix vector with a streaming derivation. CPU remains `O(b)` initially; temporary RAM can be `O(W + R + E)` instead of `O(b)` decoded headers. |
| `manifest_input`, `header_records` (`node/manifest.rs`) | Collect all main ids through `last(E)` and all header references through the starting boundary; derive every earlier header to produce only the requested records | Stream prefix derivation and retain only the epoch/anchor records needed by the manifest. Avoid replacing decoded headers with an equally unbounded vector of ids/Arcs. |
| `HeaderSync`, `sync_ancestor`, `install_snapshot`, `commit_snapshot` (`node/headersync.rs`) | Separate full best-header path/tree; installation builds a whole `Vec<Header>` and then the new live tree | Peak RAM remains `O(H)` without disk-backed staging/streaming here too. The existing logical header-count/work bounds still apply. |
| HISTORY replay and D200 reconstruction (`node/history.rs`, `node/snapshot_rebuild.rs`) | Fetch arbitrary old headers from the resident map; apply body/state checks sequentially | Owned old headers can come from a consistent disk read; reconstruction still verifies every state root. |
| HISTORY/tail-proof failure and checkpoint rollback (`history.rs`, `tailproofs.rs`, `set_checkpoints`) | Can invalidate/rebuild below a recent live frontier | Must remain supported even though ordinary valid deep forks are refused by local policy. A local frontier is not consensus finality. |
| Network and RPC adapters (`net/mod.rs`, `net/manager.rs`, `rpc.rs`) | `NetNode::header` already returns an owned clone, but core lookup is borrowed; some Option wrappers assume memory access cannot fail | Error propagation must prevent a local disk failure from causing peer penalties or a false unknown-parent classification. |

The current RandomX seed lookup can reach 2112 blocks back (`RX_EPOCH = 2048`, `RX_LAG = 64`)
while the existing undo horizon can be smaller. A frontier based only on `R` therefore
requires correct disk-backed prefix ancestry; it cannot substitute the nearest hot header
for the actual seed block. For a side branch, the requested seed must come from that branch
where it differs, not blindly from `main_at(seed_height)`.

## Two storage prerequisites

### Cumulative work is not currently a usable durable index

`kd_storage::BlockMeta` has a cumulative-work field, but current node writes use `[0; 32]`
in genesis/body/status/invalidity/state-only/snapshot paths. `NodeCore::cumulative_work`
reads only `HeaderTree`. A compact frontier cannot start trusting those existing zero
metadata values.

A migration could fill the existing field or add explicit derived-work anchors. It must
recompute from checked stored headers/targets, retain genesis/network/branch binding and
remain crash-safe. All status-only writes must preserve the work value instead of zeroing
it. Backfill should be resumable/batched; not one durable transaction per historical block.
The current schema version is 1. Reusing an existing field changes its guaranteed meaning
and needs an explicit schema/metadata migration contract even if its byte shape stays the
same. This is local storage work, not a new consensus parameter.

### Some old side ancestry currently exists only in RAM

`NodeCore::sweep_side_blocks` calls `Store::delete_block` for old non-main blocks.
`delete_block` removes `HEADERS` and `BLOCK_META` along with bodies and witnesses, regardless
of whether a younger side descendant still references that ancestor. The Q6 leaf rule keeps
such an ancestor in RAM while a younger descendant needs it. Consequently, an arbitrary
old side-header cache miss is not necessarily recoverable from disk today.

A main-prefix compaction can leave these side skeletons resident initially, preserving
existing behavior. A subsequent attempt to bound *all* side ancestry must make it
recoverable, for example through retained derived branch-anchor/skeleton data. Simply
changing every `headers.get` to `store.header` is incorrect. Discarding a young branch or
changing its lifetime to avoid that problem would require a separate policy disposition;
this brief does not authorize one.

## Plausible staged implementation

### Stage 1: owned lookups and streaming historical consumers

Introduce an internal header-store boundary over the existing database. Main headers
stay permanently on disk. Hot recent headers may stay resident; misses return owned
headers with explicit `Result<Option<...>>` semantics. Validate canonical encoding and
id/height/index binding when loading records. Use existing batch/message bounds and the
existing undo horizon; no new protocol limit is needed for this stage.

Migrate `header`, `has_block`, `is_main`, header serving, HISTORY, D200 and RPC/network
adapters before removing resident data. A local storage error must stay local and must
not turn into D201's young-unknown penalty. The borrowed `Option<&Header>` core API cannot
transparently load and evict values from `&self`; its ownership contract must change or a
new owned accessor must replace all relevant callers.

Refactor `main_header_state`/`header_state` and `manifest_input`/`header_records` to fold a
header stream rather than materialize whole prefixes. Keep rolling windows, the required
undo range and required manifest output records. This removes avoidable temporary `O(H)`
allocations while preserving the current derivation and checks. It does not itself remove
the full `HeaderTree`, so it is a useful partial step, not completion of N12.

### Stage 2: durable work and a compact live main frontier

Persist or reconstruct trusted cumulative-work anchors first. Retain only the main suffix
needed by the existing undo horizon plus active side nodes and explicit branch/main-prefix
anchors in the live fork graph. Header data below it remains addressable on disk. Preserve
the below-base portion of the accepted undo range: a fork within the horizon but below a
snapshot base must still produce `BaseDisconnected` and re-sync, not an ordinary unknown
parent or a refused too-deep fork.

For an ancestor lookup that enters a proven common main prefix, `main_at(height)` can
supply the historical id. For an active side path, retain/walk its branch skeleton until
the common prefix is established. Ordinary accepted reorg paths stay inside the frontier;
known older fork attachments still use the existing local refusal, not invalidity.

Do not remove old prefix nodes from the eligible index and assume ties are impossible.
Preserve greatest-work/first-seen ordering, saturated-work behavior and the existing
standalone `HeaderTree` zero-work API cases. A compact node-specific graph can carry a
prefix candidate/anchor summary and retain active first-seen sequence values; the current
standalone tree can remain the full reference implementation during migration. Exact
first-seen metadata needed across cache eviction must survive that eviction, without
inventing a different restart rule.

Old-history invalidation needs an explicit reset/rebuild path. If a checkpoint or checked
HISTORY/tail proof invalidates an old main block, invalidate the affected stored/main
suffix and live branch descendants, rebuild the native state as today and reconstruct
the frontier around the resulting state. A cache miss must never make `mark_invalid`
a no-op, and the ordinary undo-horizon refusal must not block this corrective path.

This stage can remove the permanent `O(H)` decoded-header and eligible-index residency
for the main prefix. Resident cost is then governed by the existing live frontier,
retained side skeletons and smaller epoch-level state, rather than a claim of constant
RAM for the entire node.

### Stage 3: snapshot header staging and peak-RAM control

The separate `HeaderSync` still keeps its best path and installation materializes it.
A database-backed staging generation can retain checked header/work/parent facts while
keeping only a live frontier/bounded read batch in memory. Preserve the existing logical
header count, highest-work/first-seen and eviction rules; this is not permission to accept
more headers or weaken verification.

Stream snapshot validation/installation from a consistent staged path instead of building
another full decoded-header vector. Tie work/results to the branch/boundary and sync
generation and recheck those bindings before committing. Long historical work should not
hold the node mutex for unbounded disk reads; existing generation checks and immutable
read snapshots provide the starting mechanism. Installation, main-height remapping and
derived indexes still need atomic crash-safe commit semantics.

Without this stage, a bounded live `NodeCore` can still experience height-proportional
peak memory during snapshot synchronization.

## Required invariants and validation

- Every main header remains available after cache eviction/restart, including state-only
  nodes. Missing/corrupt local data is never a verdict against a peer or consensus block.
- Main membership and fork/seed ancestry use a coherent branch/index snapshot. Extend the
  D201 race coverage to disk misses, cache eviction and concurrent tip change.
- Fork ordering matches the full scan/reference graph across insertion, invalid/refused
  propagation, eviction, equal/zero/saturated work and reorg restoration.
- Valid deep forks remain local refusals; a below-base but within-horizon fork re-syncs;
  old invalid-history correction remains possible however old the failing block is.
- Side ancestors needed by retained descendants are never discarded without recoverable
  branch facts. Disk misses must not manufacture main-chain seed ancestry for side blocks.
- Work anchors are bound to exact headers/parents/genesis and survive every status write,
  reorg, snapshot install and crash/restart migration point.
- Streamed economics/manifests must match the current implementation byte-for-byte, with
  bounded temporary memory. No proof/body/state/encoding check is removed.
- Measure both steady-state and peak RSS against synthetic long histories and long-lived
  side branches, together with disk-read counts and node-lock hold times. No measurements
  have been made for this proposal.

The implementation crosses `kd-storage`, `kd-node` header/fork APIs, snapshot/HISTORY/
manifest code, network/RPC error propagation and their tests. It is a distinct, reviewed
engineering wave rather than a small follow-on cache substitution. No new protocol,
consensus parameter, retention window or owner acceptance is authorized or assumed here;
any discovered need to change those rules must be surfaced separately.


## Streaming-prefix implementation (2026-11-24; fd68 gates passed)

The isolated `header-streaming-1` worktree, based on `historical-commit-017`, implements only the
streaming-prefix portion of Stage 1:

- `main_header_state` preflights every indexed/header-reference lookup under one stored
  main-index read snapshot before economic derivation, then streams the same snapshot
  into `header_state`, without a cloned `Vec<Header>` prefix. The allocation-free first
  pass preserves a later storage/index error's precedence over earlier invalid economics;
  an earlier missing indexed/header record still wins over later lookup failures.
- `header_state` retains only the existing economic state, the last `MTP_WINDOW`
  timestamps and the last requested horizon's undo records. It does not preallocate from
  an unbounded requested horizon. Genesis, all economic checks and the returned state,
  timestamps and undo mapping retain their existing meaning.
- `manifest_input` no longer retains every historical block id or a whole prefix vector
  of header references. It preserves the existing allocation-free main-index completeness
  preflight before epoch body reads, then performs additional indexed lookups within the
  same storage read snapshot while deriving header records. This deliberately keeps
  missing-index versus missing-body error precedence. It adds indexed reads rather than
  claiming a measured CPU or I/O speedup.
- Required epoch bodies and anchor-range output records remain allocated. The same
  immutable node borrow and stored read snapshot bind the inputs to one current branch.
- The snapshot installation caller adapts to the streaming helper, but its existing full
  `chain: Vec<Header>` is unchanged: that separate peak-memory residual belongs to Stage 3.

No resident `HeaderTree`/header-cache retention, public header API, cumulative-work storage,
validation rule, policy or parameter changes are included. Economic rolling windows and
per-epoch commitments are unchanged. This removes avoidable whole-prefix temporary
allocations; the live `O(H)` header map/tree and other documented residuals remain, so it
is not completion of N12.

Focused tests compare streamed outputs with the previous eager slice algorithms across
short/genesis chains, MTP, short-term economic and undo boundaries, zero/large horizons
and anchor-output ranges.
They also cover corrupt genesis/economic fields, immediate propagation of injected storage
errors without reading past them, indexed preflight error precedence before derivation,
and missing main-index/body/header mappings. Existing
manifest-native-replay and snapshot-sync suites remain necessary integration checks.
The implementation author ran only rustfmt/diff checks locally. The subsequent serialized
fd68 operational candidate passed actual fast and full root+wallet (1,204 passed/0 failed/
38 ignored); the owned-reader stack below was then validated separately. This does not
measure I/O, RAM or a new real E2E workload.

## Owned decoded-main-suffix implementation (2026-11-24; QC5 gates passed)

The separate `header-cache-owned` source implements the next protocol-neutral boundary.
Its fd68-based stack plus anchored-root and header-I/O fixture corrections passed actual
QC5 source `0982bc91`. No durable work index, compact frontier, HeaderSync disk staging or
epoch-map change is included in that validated stack.
The full HeaderTree and all currently retained side-header payloads remain resident.

`HeaderReadView` observes one storage Snapshot and immutable full-tree/decoded-cache facts.
Header values are owned and fallible. Unknown graph ids remain absent, including disk-only
stale side records. A missing decoded known id may load from disk only when that same snapshot
maps its graph height to the requested main id. Canonical decode, block id, height and parent
must agree. Missing/corrupt local rows and I/O errors propagate as local NodeError values;
they never become an unknown parent or a peer-invalid verdict. Side payloads cannot assume a
canonical disk row survives Q6 collection, so they remain in the existing decoded side cache.

A separate height-to-id map contains only the decoded CURRENT-main suffix and genesis,
with at most `undo_horizon + 2` entries. Startup streams the parent needed for target derivation
while populating the unchanged full fork graph; it caches only that suffix. Connecting a block
updates/evicts the bounded main-cache entries after successful state/disk commit without I/O or
a scan of all side values. A disconnect/corrective rebuild prepares the new suffix before
committing. Cold main values that become retained side headers are likewise captured before
main-index removal and inserted into the side cache only after successful commit. Failure does
not prematurely promote/drop cache values. Deep HISTORY/checkpoint correction can therefore
still consume O(H) temporary/side RAM, matching the retained-information semantics.

Historical serving, economics/manifests, header validation, HISTORY/D200 reconstruction,
checkpoint checks and snapshot callers use owned values/coherent views where payload reads are
needed. Main membership propagates errors. The f3 folds accept borrowed or owned items without
collecting the prefix. Their original preflight order stays intact, including index completeness
before manifest epoch-body reads and historical-header derivation after those body reads.

NetNode's affected disk reads return Result. Serving a failed local read logs a local failure
and emits no false empty Headers/StateFields or BlockNotFound. Snapshot state-vector validation
keeps a local header-read/task failure separate from a false peer-provided state-root check.
Optional chain-witness prefill records local unavailability while retaining mempool/peer-known
stem copies, their timing protection and the ordinary request for the missing witnesses; it
does not leave an unsent request in a fresh Witnessing state that could time out the peer.
True unknown/unheld data retains its existing unavailable response. No admission, peer score,
retention, fork order, restart rule, wire encoding, consensus parameter or CLI option changes.

HeaderSync remains its original full logical map/tree, count bound and eviction mechanism.
Cold main data below its root is read through the coherent view, while known-header skipping
uses complete fork facts. Snapshot installation still builds the full chain vector and then
rebuilds the full graph; only its decoded CURRENT-main cache is reduced. This feature removes
one resident O(H) decoded-main contribution. It does not close N12 or establish a total/peak
RAM bound: full graph/index residency, HeaderSync peaks, retained side ancestry and epoch-level
state remain the documented residuals.

New regression source covers decoded-main count/restart/serving, missing/truncated/wrong-id cold
rows, injected I/O and coherent snapshots, retained side ancestors after DB deletion, deep
corrective promotion and failed-preload atomicity, and a 5000-header cache/RandomX seed model
with different side ancestry. An explicit snapshot/state-only/restart case checks cold headers,
full sync membership/counts and below-root access. The f3 prefix suite gains a cold-header versus
missing-epoch-body ordering case. Mock-TLS wire regressions cover failed mandatory reads without
false replies/scores, plus optional-prefill GetWitness emission/copy reuse and retained stem
hold timing. These are unit/in-process mock regressions, not real proof/RAM measurements.

Actual QC5 completed all 50 stages at 20:30:09 UTC: early workspace/all-target Clippy,
40 focused cases (chain14/cache12/prefix7/header-IO6/history1), ten integrations with
135 per-command cases, normal changed-crate/reverse-dependency fast (568 passed/0 failed/
11 ignored) and normal full root+wallet (1,231 passed/0 failed/38 ignored). Per-command
counts overlap. All 18 command/source-after pairs and final raw0982 guard passed. Public
420-file evidence is bound by manifest `431326ed47de9aa23e8914f50cdf1fdaa55a2a33bd022fd6457cffc5f3198c03`;
separate raw-after/owned-cleanup evidence is bound by `c63ff0e5cbcb3ee4d7122ecf80d2063a46ba94535d21790f634cfcd31ce29082`.
The prior Q2 cold-root failure, Q3 fee-fixture failure and Q4 clone-on-Copy Clippy failure
remain preserved; see progress for their exact corrections and capsules. No measured
steady/peak RSS, read counts, lock hold times or new-code real E2E result follows.

### Review correction: local checkpoint and StateFields failures

The first source-review round found two local-error classification gaps in this draft.
`header_jobs_with` now defers only the specific checkpoint mismatch for a nonempty already
checked attach segment. A below-checkpoint refusal and every local membership/storage error
propagate for both empty and nonempty attach segments. Selective test-only membership faults
exercise the actual checkpoint walk after successful hot base/MTP reads and a cached Econ;
separate controls retain mismatch deferral and below-checkpoint refusal.

`sync_header_at` now treats an absent main-index row at or below its known sync root as local
corruption. Inactive sync and out-of-range queries still return true absence. The StateFields
validation context also requires every expected header: an unavailable required header is a
local failure, never a false state-root mismatch. Additional source regressions remove the
real height-1 main-index row below a cold sync root, and send real wire StateFields replies
through the asynchronous manager verdict. Valid right-length fields with a local hole, I/O
failure or lost sync context must neither score the peer nor attempt snapshot installation.
Wrong roots/block ids and short replies retain their prior distinct outcomes. Test-only
phase setup and result counters do not manufacture a snapshot proof or bypass root checking.

One earlier unexecuted test called `expect` on `Checkpoints::new`, which returns `Self`;
that test-call error was corrected in the same review batch. The corrected regression
source was included in the actual QC5 gates above; that result does not activate the
separate durable/frontier foundation or remove the full-tree and snapshot residuals.

## Combined implementation validation (2026-11-25 UTC)

Private source F `historical-commit-029`/tree`f1e95814` adds the reviewed durable derived-work
index, storage coordination and nonactivated frontier foundation to the owned-reader
stack, together with HISTORY local-publication rollback and the corrected completion
marker fixture. The exact final composition passed V5 all41 stages/22 command-source-
after pairs: storage26, focused61, ten integrations135, normal fast615/0/11 and normal
full root+wallet1,265/0/38. Per-command counts overlap. Public391-file manifest849a073c
and separate fresh raw/115-identity cleanup01c2f31c were independently accepted by Root
(closeout835ee970). The prior workflow/Clippy/fixture failures remain in progress and
their immutable capsules; none is relabeled PASS.

This advances the durable-work portion of design Stage2 while retaining the full
production HeaderTree, all live authority and actual schema2. The private first-seal/
ordinary source tranche and future native bridge/writer conversion remain separate
unexecuted component work. Live frontier activation/eviction and snapshot disk staging
are unresolved. No total/peak RSS bound, read-count/lock-time improvement, new-code
real E2E, release image or N12 completion follows. See the durable-work and compact-
frontier contracts for the exact validated and still-deferred boundaries.

## Snapshot header lookups and work-index preflight (2026-11-28)

`sync_header_at` and `snapshot_candidates` no longer allocate a vector of the
entire staged best chain to select one header. They query the selected staging
branch's ancestor at the requested height. The candidate lookup walks no more
than `PRUNE_DEPTH` parent links; the generic above-root lookup can still walk
back to the root, but uses constant auxiliary space and can stop immediately
above the best tip. At or below the root, `sync_header_at` still uses the
fallible stored main-chain view. Candidate selection still excludes claims at
or below the root from its staged deep-claim count.

The snapshot regression exercises the same lookup height on two competing
branches before and after the more-work branch takes over, the root and tip,
the absent height above the tip, and the resulting snapshot candidates. The
full staging tree and snapshot installation's full header vector remain.
There is no change to fork choice, snapshot validation, storage format or
consensus parameters, and no measured RSS improvement is claimed.

Snapshot installation's work-index preflight binds the old stored prefix to
one live endpoint and checks each consecutive height and graph parent while
checking its stored work fact. The old implementation repeatedly walked from
the live tip to every prefix height. The new preflight performs at most one
backward walk plus one linear pass, preserving the binding of every indexed
ancestor. A regression substitutes a real sibling with otherwise valid work
at the endpoint, requires rejection with unchanged node state, and retries
the same snapshot after restoring the right index row.

Separately, the private schema-3 reorg/read-fence prototype passed 20 storage
graph and 17 native driver component cases on tree
`historical-tree-071`. New ordinary storage snapshots stay
closed during staged changes; older redb snapshots retain their previous view.
A lost native publication acknowledgement suspends the attempt rather than
inventing a receipt or initiating compensation. That tree is not integrated
or activated. The fence alone does not quiesce RPC, mining and network consumers
that already hold a view. There is no real terminal consumer publication or
restart recovery; ordinary `Store::open` still refuses schema 3. These results
do not remove the live schema-2 `HeaderTree` or close N12.
