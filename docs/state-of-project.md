# State of the project

Experimental, under development and not externally audited. No mainnet or production-value
use is supported. A prepared source tree does not establish release or testnet readiness.

## Implemented and tested behaviour

The implementation includes a node, wallet library/CLI/RPC, light desktop wallet in its own
repository, transaction and recursive epoch proofs, snapshot/history synchronization,
aggregation/pruning, reorg handling, RandomX mining, Stratum and P2Pool. The independent Python
reference checkers test conformance; they are not an external security audit. Test names,
commands and historical measurement conditions are documented in testing.md and benchmarks.md.
The retained review records are internal technical reviews, not external audits. The latest
pre-export combined-source gate passed 1,391 tests with no failures and 39 ignored. It
covered the prioritized chain-storage and wallet repairs, but does not validate this split
source export, certify release artifacts, or close the remaining audit findings.

## Explicit limitations and remaining checks

- Public testnet genesis time/Bitcoin anchor/difficulty, release version and canonical service
  endpoints/operators have not been selected by this draft; compiled launch lists are empty.
- The canonical forge/site, authenticated public rosters, expiring signing keys, hybrid security
  recipients, tested private reporting channels and reproducible signed release evidence are
  prerequisites. Their existence is not asserted by templates or this source export.
- Real ARM/phone proving and mining measurements and real Windows/macOS checks remain incomplete.
  The x86 one-thread phone proxy is not a phone result; the revised proof-size/verification
  goals and older unachieved phone goal remain stated in spec/04-circuit.md and benchmarks.md.
- Current epoch aggregation/bandwidth and Tor/overlay/P2Pool performance require the documented
  real-network validation; historical Poseidon2 costs must not be presented as current
  Poseidon1 measurements. Shared-host load and statistical limitations remain in the reports.
- Mainnet remains gated on the external cryptographic/security review, including A-Q3
  simulation-extractability, and the machine-checkable specification required by spec/04 and
  spec/08. Internal reviews/reference checks do not satisfy those gates (D194).
- No independent release builders currently exist. Testnet D195 requires matching builds on
  at least two founders' own machines and both signature types. Mainnet retains its stronger
  independent-builder quorum. No signatures or operator appointments are fabricated here.
- Periodic LDE, cache/header retention, real lagged-reorg recovery, P2Pool simulation and
  platform validation follow-ups must be assessed against the current tested source; this
  baseline statement does not claim that later work passed.

## Decision and measurement references

Specification decisions retain their IDs, dates, acceptance status and technical rationale.
The owner review of 2026-10-22 accepted the then-recorded implementation decisions through D124;
D126's derived values were accepted on 2026-11-19. D127-D173 were reviewed on 2026-11-15, with
amendments D176-D186. Further recorded implementation details, including D196's adaptation,
were accepted on 2026-11-19 as recorded in spec/README.md. This editorial export adds no
protocol decisions and changes no cryptographic constants, wire encodings or consensus tests.

Historical register references C3 (phone measurements), A9 (current aggregation costs) and Q18
(signature-slot constraint review) refer to the limitations and technical evidence above.
The run-G findings N14 (reannouncing epoch proofs returned by a reorg) and N15 (reconstructing
expired claimed snapshots from HISTORY) were addressed in the baseline implementation (D200);
real later reorg/performance validation remains distinct from those source fixes.
Whether a future protocol version should replace Poseidon1 with a standard hash remains a
research/design question, not an implemented change (D191).

Historical measurement and review labels in this export are not Git object IDs or
Git refs. They identify internal benchmark revisions without carrying the private
repository history. They do not designate independently rebuildable public releases.
