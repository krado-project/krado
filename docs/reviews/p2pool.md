# P2Pool review (branch `p2pool`, 2026-11-13)

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Two reviews of the P2Pool work (D164–D171): an independent Python reference written from the
spec only (`refimpl/independent/p2pool_ref.py`, ambiguities in
`refimpl/independent/P2POOL_AMBIGUITIES.md`), and an adversarial code review of
`historical-commit-046..historical-commit-013`. Every finding was checked against the code before acting.

## Independent reference

All vector sections matched on the first run. Its ambiguity list led to spec clarifications in
06 §6.12 (parameter ranges, malformed side data, the decoding bound of 16 uncles, the pruned
coinbase, no uncle at height 0, message bounds, the anti-spam window); see the resolution note
at the top of `P2POOL_AMBIGUITIES.md`.

## Adversarial review

| # | Finding | Severity | Disposition |
|---|---|---|---|
| 1 | One forged sync-base share (difficulty 1, `cum_difficulty` 2^127, unknown parent) became every node's tip, pruned the honest chain and stopped templates; it spread through `PoolTip` | high | Fixed: fork choice by checked work (`local_work`, 06 §6.12.4, pending owner review item 10), `difficulty ≥ MIN_SHARE_DIFFICULTY` for every share, `ShareChain` must start at the requested id (20 points) |
| 2 | `side_height + 1` on untrusted values (overflow panic in debug builds) | medium | Fixed: decoding bound `side_height ≤ 2^48` (06 §6.12.2), saturating arithmetic |
| 3 | The push token bucket dropped the replies to our own sync requests; a fresh node mined a private first share while syncing | medium | Fixed: replies to own requests bypass the push bucket; requests are paced and retried; no first share while a sync runs |
| 4 | Retried orphans were never penalised and ran without a concurrency bound | medium | Fixed: retries behind a semaphore (4), invalid retried shares reported to the overlay (100 points), orphans also bounded by 64 MiB |
| 5 | Address book without eviction or source limits (eclipse) | medium | Fixed: 1 024 entries, at most 32 learned per connection, random replacement when full, forgotten after 5 failed dials. Not the full bucket table of 6.8 (open) |
| 6 | Outgoing queue bounded by message count only | medium-low | Fixed: 16 MiB byte budget per peer (messages up to 64 KiB always fit) |
| 7 | `check_template_header` mapped clock skew and internal errors to "invalid" (ban) | low | Fixed: `-32012` for a future timestamp, `-32603` for internal errors, neither penalised |
| 8 | A pruned share with incomplete context was treated as invalid | low | Fixed: not verifiable now, the full share is requested |
| 9 | `check_template_header` and the template options are reachable on a public RPC | low | Kept: `get_block_template` already is, and the public listener's per-client limits apply; noted |
