# Durable cumulative-work index

Implementation contract, 2026-11-24. This is local database engineering for N12. It
does not change consensus, branch eligibility/retention, first-seen order, peer
scoring or snapshot verification. The full live HeaderTree remains authoritative
for live fork choice. No smaller-RAM or faster-startup claim follows.

Schema 2 adds a derived `work_facts` table keyed by block ID. Its canonical fixed
record is height (u64 little-endian), parent ID and cumulative work (256-bit
big-endian). The old BlockMeta work field stays non-authoritative; status updates
cannot erase the independent fact. Status 5 still means below the snapshot base.
A fact records mathematics, not PoW/body validity, graph membership or eligibility.

The work-index metadata has an explicit format version and binds genesis and the
exact accepted Params debug bytes already used by the database. It records the
selected main tip, an optional checked cursor and readiness. A ready record must
have its cursor at its selected tip. Missing metadata is uninitialized; neither a
schema number nor a nonzero legacy work field implies readiness.

After network/Params compatibility checks, before returning a node or serving
peers, opening streams canonical main headers in bounded chunks. Each header's ID,
indexed height and parent must agree. Genesis work is the existing nonzero
`work(initial_target)`; each child adds work of the existing parent-based ASERT
target, with the same pow-limit cap and saturating U256 addition as HeaderTree.
The migration requires no retained bodies or fresh RandomX computation.

Each chunk commits facts and cursor atomically. Resume checks the selected branch,
genesis, Params, cursor and already covered prefix, and never combines different
branches. Ready work is compared with the recomputed current main prefix on every
startup. Missing/corrupt promised rows fail locally. No silent healing, zero-rank
fallback, false orphan classification or peer penalty is permitted. A failed or
uncommitted chunk cannot publish its cursor. The chunk limit is an internal
scheduling bound, not a protocol or retention parameter.

Normal header admission writes its fact with the header/body transaction. Main
connection, disconnection, corrective rebuild, HISTORY failure and snapshot
installation maintain the ready-tip binding in their existing atomic batches.
Snapshot facts cover unchanged prefixes too. Status changes, state-only body
removal and witness/proof pruning preserve facts; deleting a stored block deletes
its fact. A side ancestor already swept from disk can remain live in RAM, as
before; no disk fact is required to replace that live skeleton. Legacy disk-only
side rows remain unindexed until normal checked admission, and are not resurrected
by a work lookup, restart or snapshot reset.

The public stored-work read is fallible and returns mathematical metadata only.
It uses one coherent read snapshot, validates the ready environment and known row
bindings, and does not alter graph membership. Current-session first-seen values
remain in the full tree. Restart/snapshot main-only ascending insertion order is
unchanged; no global historical arrival order is introduced.

This index relies on the database's existing local-storage trust model, not a new
authentication scheme against a consistent hostile database rewrite. Startup
continues to verify the whole current header prefix; no verification CPU is
skipped. Compact live frontiers, side-skeleton persistence, eligible-prefix tie
summaries, epoch maps and database-backed snapshot staging remain separate work.

The metadata format is version 1: fixed little-endian version/length, exact Params
bytes, genesis, selected tip, canonical boolean tags and optional cursor. Params
metadata is bounded at 16 KiB; a cursor carries height, ID and big-endian work.
Malformed lengths, tags, versions, trailing bytes and ready/cursor disagreement
are local storage errors. Backfill transactions handle at most 128 headers.

Validation update, 2026-11-25 UTC: the final composed source F `historical-commit-029`/tree
`f1e95814` passed actual V5 all41 stages/22 command-source-after pairs, including full
kd-storage26/0/0, node work-index11/0/0, all61 focused cases, ten integrations135,
normal fast615/0/11 and normal full root+wallet1,265/0/38. Counts overlap across
commands. Its391-file public manifest849a073c and separate fresh raw/115-identity
cleanup01c2f31c were independently accepted by Root under835ee970. This is validation
of the final composition, not a separately executed durable-only gate.

Disposable fixtures cover atomic abort, schema1 upgrade without readiness, strict
encodings, bounded interruption/database reopen, promised-row and branch/cursor/
Params corruption, genesis work offset/saturation, actual legacy node opening,
reorg/checkpoint correction and retained RAM-only side ancestry. Snapshot/HISTORY/
tail-proof/reorg integrations retain their real transition comparisons. No power-loss/
physical commit-I/O fault test, migration of user data, startup/RAM speedup or removal
of the full authoritative HeaderTree is claimed. Compact authority, writer conversion
and snapshot staging remain separate work; N12 is OPEN.
