# Compact-frontier foundation: nonactivated contract

This isolated draft starts at D6d8 plus the exact approved durable composition
`0f8bbb81`/tree`2b57d18b`. Its basis is approved PLANv4`ee6f43e3`, including the
closed-writer/stable-backend assumption, first-seal authority, separate committed
and RAM epochs, acknowledged abort, and bounded PendingGc continuation.

This package is a FOUNDATION, not activation. NodeCore continues to own the full
HeaderTree; generic HeaderTree/HeaderSync are unchanged. No production eviction,
peer/consensus/retention parameter, crypto/dependency or public runtime flag is
introduced. Writer/adapter conversion and the full native startup/snapshot bridge
must be complete and independently reviewed before the new graph can be used.
The original isolated source draft had not executed Rust/DB tests. Its later final
composition F `historical-commit-029`/tree`f1e95814` passed actual V5 all41 stages/22 command-source-
after pairs, including storage26, kernel7, node work-index11, HISTORY publication3,
all61 focused cases, ten integrations135, normal fast615/0/11 and full root+wallet
1,265/0/38. Counts overlap. Public391-file manifest849a073c and fresh raw/115-identity
cleanup01c2f31c were independently accepted by Root under835ee970. This is composed
validation, not independently executed durable-only/foundation-only gates.

Storage interfaces use opaque owner/build/coverage/receipt types. Every Store alias
shares one coordination object. An owned redb WriteTransaction supplies exclusive
writer ownership before visibility registration; borrowing a std MutexGuard from
Store across a NodeCore mutation would incorrectly change the existing owned-batch
contract. A shared visibility gate binds read-snapshot creation to its certificate
and covers commit/RAM-handoff/new-certificate publication. No unsafe/self-reference
or additional locking dependency is needed. A waiting writer registers only after
acquiring the owned database writer, so cannot invalidate its predecessor.
Build exclusion is an owned coordination permit across chunks: a foreign writer
which has acquired redb ownership rejects and explicitly aborts instead of waiting
on the builder that needs that writer. Snapshot creation uses visibility→begin_read
only and never waits for Store writer ownership under that gate.

Generic batches are UNTRACKED after an owner exists and revoke coverage before
their mutation path is returned. Restricted data writers cannot write graph keys.
An owner/build writer or checked operation is a different opaque authority; raw
rows/counts/bools do not issue coverage. Explicit abort acknowledgement is distinct
from Drop. Uncertain commit/abort/handoff leaves unavailable state; no old flags or
pending GC can be cleared by restoring a membership certificate.
The foundation has NO persistent VerifiedBuild/checked-commit issuer and never
assigns a covered certificate. Its opaque authority types cannot be constructed by
codec/bool/callback. Schema3 generation records are codecs/interfaces only; Store
still writes schema2 until the separate persistent package is ready. Restricted
DataBatch currently remains conservatively untracked, so it grants no preservation
shortcut before full error-observation/writer conversion. These incomplete paths
are structurally unavailable, not TODO/panic or fake covered test fixtures.

Writer inventory: structural initialization before owner/seal; generic Store::batch;
protected generation build and first publication; checked graph publication;
restricted body/witness/state writes; active collected-row maintenance; retired-only
maintenance; and registered UNTRACKED fault hooks. Existing schema/work-migration
fixtures which directly use redb run before any frontier owner. All active writers
and adapters must be inventoried/converted before activation; no hidden default
covered path or destructor acknowledgement is permitted.

The bounded LiveChain library kernel keeps only the recent main suffix, constant
prefix/cut state and actual side skeletons. Cold facts are owned/fallible through a
covered view; all eligible RAM interiors participate in fork choice. Sequence and
same-session cuts retain identity, generation and canonical bindings. Normal graph
queries fail locally during selection/pending-GC barriers; known invalidity can be
latched before any new cold read. The executed kernel tests compare against the unchanged full
tree/reference, including zero/MAX work, ancestry, marks and exact GC order.
This first kernel represents one canonical revision plus projected side insertion,
marks, ancestry/ordinary current-tip paths and bounded pending RAM-GC phases. Native
main replacement/cut remapping, stale cold-ticket rebinding and disk-queue phase B
remain in the later owner bridge; no always-success stub stands in for those paths.
Model tests adopt private projected states only, not fabricated Store certificates
or commit receipts. Generation metadata decoding also grants no authority.

Full main-change/native-state publication, application adapter conversion and
activation are separate work. The final-composition gates above do not authorize
production coverage issuance, graph ownership/eviction or schema3 activation. The
newer first-seal/ordinary primitives remain a distinct unexecuted source tranche
requiring actual type/component checks and later complete wiring/normal full gates.
No memory/RSS/throughput improvement, new-code real E2E or N12 completion is asserted.
