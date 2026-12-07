# Governance of krado without its founders

Status: the owner took the decisions of §13 on **2026-11-13**. This document supplies the
proposed text of KIP-0001 (§4). A source preview alone does not accept or activate that KIP,
appoint a Core Team, or announce trusted keys. Once formally adopted, it binds the Core Team
and the maintainers until it is changed by the process it describes.

The founders intend to publish krado anonymously and then step away. This document says how the
project keeps being developed, reviewed, released, funded and defended without them.

The model is Monero's:

- a **Core Team** that holds the infrastructure keys and the fund escrows and settles disputes;
- **maintainers** appointed by the Core Team who merge by rough consensus;
- a research group;
- community crowdfunding;
- reproducible builds signed by several builders;
- a vulnerability response process;
- logged meetings.

Monero's own weak points are corrected (Appendix A.1): a published roster, a quorum for every
fund movement, a deadline for disclosing losses, and release builders who are independent of the
Core Team.

The model is adapted to four constraints that Monero does not have:

1. **Everyone is pseudonymous**, founders and successors alike. There is no legal entity, no
   bank account, no registered trademark and no real names. Authority comes only from keys and
   from a visible record of work.
2. **The infrastructure is Tor-only.** The site, the forge and every project service are onion
   services. The only clearnet presence is read-only git mirrors created over Tor.
3. **There is no protocol funding.** No premine, no founders' reward, no dev fund (D7, spec 05
   §5.11). The only protocol payments are the block reward to miners and the epoch-proof share
   to whoever proves epochs (`AGG_EMISSION_SHARE` 3%, `AGG_FEE_SHARE` 50%, D18, D367); neither goes to
   developers. Development is funded by donations in XKD after mainnet, and is unpaid before it
   (§7).
4. **No founder remains as a fallback.** Every critical function has several independent holders
   from the start:
   - at least three for the Core Team, merging, release signing and security;
   - at least two for every fund and every service.

Appendix A summarises how Monero, Grin, Zcash and Bitcoin handle the same questions, with
sources. §2 lists what this document takes from Monero and what it changes.

## 1. Principles

- **The protocol is the specification; the software is what users choose to run.** The Core
  Team, the maintainers and the builders cannot force anyone to upgrade. A change that users,
  miners and aggregators do not run does not happen. This is the final check on every role below.
- **Specification first.** `spec/` remains the source of truth, and its decision log the
  normative history. Behaviour changes are proposed as KIPs (§4). They land as spec changes with
  a decision-log entry, before the code or together with it.
- **No single point of failure, no single point of coercion.** No one person can merge a change,
  publish a release, move funds or redirect a service alone. A pseudonym that is arrested,
  bribed, compromised or simply gone must not be able to stop or hijack the project.
- **Powers are separated where that reduces key-person risk.** The Core Team holds keys and funds
  but does not build releases alone: at least two of the builders who sign a release are not in
  the Core Team (§3.5).
- **Verify, do not trust.**
  - reproducible builds signed by several builders;
  - a published roster;
  - published full viewing keys of every fund wallet;
  - signed approvals and a payment proof for every payout;
  - logged meetings.
- **Rotate rather than hand over.** A secret that passes from one person to another stays with
  the first one. Successors create their own keys and onion services; old ones are retired.
- **Asynchronous by default.** Contributors are in every time zone and behind Tor, so nothing is
  decided only in a live meeting.
- **Pseudonymity is protected, not just tolerated.** No role requires revealing an identity, a
  phone number, a payment card or a clearnet IP address. Sybil risk is accepted. It is mitigated
  by time and track record (§3.2, §3.4) rather than by identification.

## 2. What we take from Monero, and what we change

| Monero practice (Appendix A.1) | krado | why |
|---|---|---|
| A closed, invite-only Core Team holds what cannot be decentralised (domains, website, repositories, general fund, CCS escrow, the maintainer set) and settles disputes. Its roster is unpublished, and a 2023 proposal by a co-founder to split it into workgroups was never decided. | a Core Team of 3–5 with the same powers, plus: a published, signed roster; written rules for joining, leaving and removal; recall by the maintainers; a quorum for every fund movement; key rotation whenever a member leaves (§3.2) | keeps one accountable group for what must be held by someone, without the opacity Monero is criticised for |
| C4-style contribution rules: everything by pull request, maintainers do not merge their own patches, a one-week wait unless urgent; rough consensus without votes; merge authority changed over time without announcements | maintainers are appointed by the Core Team; the merge rules are written down once, with approvals and waiting times by risk class (§3.3); changes to `MAINTAINERS` are signed and announced | without real-world reputation, written and verifiable rules are the only way to tell a legitimate merge from a hijack |
| Gitian, then Guix reproducible builds; builders publish attestations with no minimum number; `hashes.txt` signed by one person's GPG key | reproducible builds (`scripts/release.sh`) are published only with ≥ 3 identical builder signatures, at least 2 of them from builders outside the Core Team; each builder signs with **two** keys, Ed25519 and SLH-DSA (§8) | no single release key, and the Core Team cannot publish binaries on its own; the project's post-quantum stance |
| Monero Research Lab: an open workgroup with weekly logged meetings, research funded by the CCS, audits chosen with "general agreement within MRL" | research meetings and a `research` label in `meta`; the agenda is the open questions of spec 08 §8.6 and the external check of A-Q3 (D141) | same |
| CCS: a merge request, discussion, merged by Core once there is loose consensus, escrowed by Core and paid per milestone. The hot wallet, whose seed two people held, was drained of 2 675 XMR in 2023, and the loss was disclosed two months later. | the same process in XKD, after mainnet. Each proposal is escrowed by ≥ 2 Core members. Every payout needs the approval of a Core quorum. Full viewing keys and payment proofs are published, balances are capped, and losses must be disclosed within 7 days (§7). | krado's viewing keys make the escrow auditable; Monero's loss shows what one hot wallet costs |
| Vulnerability response process: PGP e-mail to two named responders or HackerOne, acknowledgement in 3 working days, a 90-day window, a private hotfix branch, bounties in XMR. The 2017 key-image bug was fixed under a cover story and disclosed three months later. | a security team of 3–5 (members may also be in the Core Team), reached through post-quantum age recipients and the forge, with the same timeline (§6) | Tor-only; GnuPG has no post-quantum OpenPGP |
| Upgrades "every six months on a set schedule" (2014), relaxed in 2020 as untenable; no formal proposal process | upgrades only when accepted KIPs need one, activated by height (spec 05 §5.12) with a fixed minimum notice (§5); a written proposal process (KIPs, §4) | a promise that cannot be kept erodes trust; an anonymous project cannot rely on personal authority to declare consensus |
| Logged meetings announced as `meta` issues; self-organising workgroups; dev meetings lapsed for two years | the same over Tor (§10), at a cadence that can be kept | same |
| Domain and servers held by Core; a stylised logo mark registered by a company | no trademark and no domain; the project's identity is its signing keys (§9.4); the onion services are held by the Core Team | nobody can register anything anonymously |

## 3. Core Team, maintainers, builders

### 3.1 Roles

| role | does | how many | appointed by | key(s) |
|---|---|---|---|---|
| contributor | anything: code, review, docs, research, testing | anyone | — | optional SSH key |
| **Core Team** | holds the infrastructure keys (§9) and the fund escrows (§7); appoints and removes maintainers and the security team; settles disputes (§3.3); runs the funding process; signs the roster | **3–5** | itself, with a maintainer veto and recall (§3.2) | Ed25519 + SLH-DSA; wallet keys of the escrows |
| maintainer | merges into `main` of a repository under §3.3; accepts KIPs by rough consensus | 3–7 per repository (target 5) | Core Team (§3.4) | Ed25519 (git signing) + SLH-DSA |
| builder | rebuilds every release and signs `SHA256SUMS` (§8) | ≥ 3 (target 5) | nobody: anyone who qualifies (§3.5) | Ed25519 + SLH-DSA |
| security team | receives and handles vulnerability reports (§6) | 3–5, may include Core members | Core Team | age `age1pq1…` recipient + Ed25519 + SLH-DSA |
| operator | runs a community service that is not a canonical project service: seed node, public RPC node, aggregator overlay seed (§9.1) | ≥ 3 for seeds | listed by maintainers in a release | their own onion keys |

The roles may overlap, with three limits:

- at least two of the builders whose signatures publish a release are **not** in the Core Team
  and did not tag the release (§8.2);
- the escrow who sends a payment cannot also make up the approving quorum alone (§7.3);
- Core members may hold maintainer rights, but at most half of the active maintainers of a
  repository may be Core members, so that the maintainers' veto and recall (§3.2) remain
  independent. The bootstrap period (§12) is exempt.

Under pseudonymity these limits cannot be enforced against one person running several
pseudonyms. They make such a person work harder and longer.

All roles and keys are listed in two files in the main repository. Both are signed by the Core
Team:

- `MAINTAINERS` is the **roster**: Core Team, maintainers per repository, security team,
  builders, and listed operators. Each entry has a pseudonym, roles, start date and status
  (active, emeritus, suspended).
- `KEYS` holds, per pseudonym, the Ed25519 OpenSSH public key and the SLH-DSA public key, and for
  the security team the age recipient. For the project it holds the current onion addresses
  (§9) and the full viewing keys of the fund wallets (§7.3).

Changes to these files are pull requests of class C (§3.3), carrying the signed decision that
justifies them. Every release includes both files, so a user who trusts one release can follow
every later change.

### 3.2 The Core Team

**Size.** 3 to 5 members. The roster is public (§3.1). Members receive no compensation for Core
duties, and never from a wallet they escrow. They may be paid through the funding process for
other work, like anyone else, under §7.3.

**Decisions.**

- Core decisions are posted as signed statements in a `meta` issue.
- A **Core majority** is 2 of 3, 3 of 4 or 3 of 5.
- **Two thirds of Core** is 2 of 3, 3 of 4 or 4 of 5.
- Unless stated otherwise, a Core majority decides after the matter has been open in `meta` for
  7 days.
- Emergency matters (§3.6, §6) may be decided at once and are reported in `meta` within 72 h.

**Joining.**

- *Eligibility:* at least **12 months** of activity under the same signing key, with a visible
  record (as a maintainer, builder, researcher, security-team member or operator), and signed
  activity in the last 3 months.
- *Nomination* by a Core member or by two maintainers, in a public `meta` issue.
- *Discussion* of at least **14 days**.
- *Vote:* the nominee joins if two thirds of Core approve, **and** fewer than half of the active
  maintainers who are not in Core object with reasons. This is the **maintainer veto**.
- The new member publishes a signed key statement. Keys of the services and funds they take over
  are generated anew (§9.3).

**Leaving and removal.**

- *Voluntary:* a signed statement. The member hands over their duties; every key they held or
  backed up is rotated.
- *Inactivity:* no signed participation in Core business for **3 months** → the member is
  removed (emeritus), and their keys are rotated.
- *For cause* (acting against these rules, abuse, a credible suspicion of compromise or
  coercion): two thirds of the other Core members, after a 7-day discussion in `meta`.
- **Recall by the maintainers:** two thirds of the active maintainers who are not in Core may
  remove a Core member after a 14-day discussion. This keeps the Core Team answerable to the
  people who do the work.

**Below three members (degraded Core).**

- No new funding proposal is opened, and no new fund wallet is created.
- Payouts are made only for milestones approved before, and need the approval of every remaining
  member.
- The services keep running.
- Recruiting is the first task. Within **90 days** the remaining members and the maintainers fill
  the Core Team under the joining rule, with the eligibility shortened to 6 months.
- With **one or no** member left, the maintainers appoint interim Core members by two thirds of
  the active maintainers. Interim members are confirmed or replaced by the normal rule after
  6 months.
- If there are neither Core members nor maintainers, the project is whatever its users and
  contributors fork. The signed releases and the published viewing keys let them continue from
  a known state.

**Disputes.** The Core Team settles disputes over process, conduct, funding and the
interpretation of this document. It also decides contested NACKs within the limits of §3.3. It
cannot change the foundational commitments (§4.3) and cannot publish a release without the
independent builders (§8.2).

### 3.3 Merge rules

Every pull request is in one of three classes; when in doubt, it is in the higher one. A
maintainer never merges their own pull request.

| class | covers | approvals (maintainers other than the author) | other requirements | wait after the last change |
|---|---|---|---|---|
| **C** consensus | consensus rules, circuit and AIR, epoch proofs and verifier keys, wire formats, cryptography, emission, wallet file and address formats, `scripts/release.sh`, vendored code, `MAINTAINERS`, `KEYS`, this document | **2** | an accepted KIP (§4) if specified behaviour changes (a fix that brings code in line with the spec needs none; `MAINTAINERS` and `KEYS` changes need the signed decision of §3.2–§3.6 instead); the spec change and decision-log entry in the same series; conformance vectors and `refimpl/` agree; full `scripts/check.sh` at the merged head | 7 days |
| **B** behaviour | node policy (mempool, relay, limits), P2P behaviour without a wire change, wallet logic, RPC, light wallet, new dependencies | **1**, plus one more review by anyone | the spec updated where it describes the behaviour; full `scripts/check.sh` | 72 h |
| **A** maintenance | tests, docs, comments, tooling, refactoring without behaviour change, CI | **1** | `scripts/check-fast.sh` | 24 h |

**Rough consensus.** An objection (NACK) with reasons blocks the merge until it is answered.

- *Classes A and B:* after 7 days of discussion, a Core majority may decide that the objection
  has been answered or is overruled. The decision and its reasons are published.
- *Class C:* an unresolved NACK by a maintainer blocks the merge. Only a **unanimous** Core Team
  may decide, after 30 days of discussion and with written reasons, that the objection has been
  answered. Consensus changes need rough consensus, not a majority.

**Signatures.** Merges are signed commits (SSH Ed25519, `gpg.format = ssh`) by a key in `KEYS`,
and `main` is protected on the forge. Users and builders check that every commit on `main` since
the previous release was merged by a listed maintainer. The script for that check is still to be
written.

**Tests.** The heavy tests need a large machine. Where no shared CI exists, the merging maintainer
states in the merge commit that `scripts/check.sh` passed at the merged head, and on what (the CPU
class, not the host name).

### 3.4 Maintainers

**Appointment.**

1. A maintainer or a Core member nominates the contributor in a `meta` issue.
2. The nomination states the record. As a guide: at least **6 months** of activity under the
   same pseudonym and signing key, at least **10 merged non-trivial pull requests** and **20
   substantive reviews** in the repository concerned.
3. After **14 days** of discussion, a Core majority appoints the nominee. The existing
   maintainers of the repository are heard first; an objection with reasons from more than half
   of them is a reason to wait.
4. The new maintainer publishes a signed key statement.

The time requirement is the main defence against Sybils. One person can run several pseudonyms,
but building several credible six-month records in parallel is expensive and visible.

**Leaving and removal.**

- *Voluntary:* a signed statement; the maintainer becomes emeritus.
- *Inactivity:* no review, merge or signed statement for **6 months** → emeritus, and merge
  rights are removed. The keys stay in `KEYS` as historical, with an end date. A return goes
  through a fresh nomination with a 7-day discussion.
- *For cause:* two thirds of Core, after a 7-day discussion in `meta`.

**Minimum size.** With fewer than **3** active maintainers in the main repository, the
repository is in *degraded mode*:

- only class A and B merges, and point releases;
- no consensus change;
- the Core Team's first task is recruiting.

### 3.5 Builders

Builders are deliberately **not appointed by the Core Team**.

- *Joining:* anyone who has reproduced two consecutive releases (or release candidates) with
  `SHA256SUMS` identical to the published ones, and has signed them with keys published at least
  30 days earlier, is added to the builder list. The entry is a class-C pull request, which a
  maintainer may not refuse without a reason under §3.6.
- *Leaving:* a builder who has not signed for two consecutive releases becomes inactive, and a
  further signature reactivates them.
- *Removal:* only under §3.6 (a compromised key, or a signature on hashes that do not match a
  correct build).

### 3.6 Emergency suspension of a key

Any key in `KEYS` can be suspended at once:

- by **any two Core members**, or
- by **any three maintainers** (this also covers Core members' keys).

A suspension does the following:

- forge rights are removed;
- the key is marked *suspended* in `KEYS` by the next signed commit;
- the suspended key's approvals and signatures are not counted;
- an escrow under suspension is asked to move the funds it holds to two other escrows at once.
  Any later spend from its wallets is visible through the published viewing key, and is treated
  as a loss under §7.3.

A suspension lapses after **14 days** unless it is confirmed by the removal rule of the role. The
Core Team publishes the reason, as far as security allows.

## 4. Proposals: KIPs

A **KIP** (krado Improvement Proposal) is required for every change of specified behaviour, for
process changes (this document, the funding rules) and for any new consensus parameter. It is
the discussion document; the spec's decision log stays the normative record.

### 4.1 Format

KIPs live in `kip/` of the main repository as `kip/kip-NNNN.md`:

```markdown
# KIP-NNNN: <title>

| field | value |
|---|---|
| type | consensus / network / wallet / process / informational |
| status | draft / discussion / last call / accepted / implemented / final / rejected / withdrawn / superseded |
| author(s) | pseudonym(s) and signing-key fingerprints |
| created | YYYY-MM-DD (UTC) |
| requires / replaces | KIP numbers |
| decisions | Dnnn entries of spec/README.md created by this KIP (filled at merge) |
| activation | none / release / height (network upgrade, §5) |

## Abstract
## Motivation            (the problem, with measurements where possible)
## Specification         (the exact changes to spec/ sections, as a diff or replacement text)
## Rationale and alternatives (every alternative considered and why it was rejected)
## Weight, privacy and security (permanent bytes per transaction, effect on the anonymity set
                          and on traffic analysis, security level and assumptions, PQ inventory)
## Compatibility and activation
## Test vectors and reference checks (refimpl/ changes, new vectors)
## Reference implementation (branch or pull request)
## Open questions
```

The *weight, privacy and security* section is mandatory. It is where trade-offs between the
project's goals are made explicit: minimal on-chain weight first, full-pool privacy, and
post-quantum security only.

### 4.2 Lifecycle

1. **Draft.** A pull request adds `kip/kip-XXXX.md`. A maintainer assigns the next number when
   the draft is merged; the draft is merged early so that it has a stable location.
2. **Discussion.** At least **14 days** (**30 days** for consensus KIPs). The KIP is presented at
   a dev meeting (§10), and the questions raised are answered in it.
3. **Last call.** 7 days, announced in `meta` and on the site.
4. **Accepted.** The maintainers reach rough consensus, recorded in the KIP's pull request with
   the approvals of class C (§3.3). If it is contested whether rough consensus has been reached,
   the Core Team decides under §3.3. Process KIPs are accepted by two thirds of Core **and**
   two thirds of the maintainers.
5. **Implemented.** The spec change is merged with its decision-log entry (`Dnnn`, which cites the
   KIP). Consensus KIPs also need the code, vectors and reference checks.
6. **Final.** The change is released, and for network upgrades activated.

Rejected and withdrawn KIPs stay in the repository with their reasons. Decision numbers keep the
existing rule: branches use placeholder numbers, and the number is fixed at merge.

**Existing decisions.** D1–D143, and any entries merged before this document takes effect, stay
as they are. They are the founders' decisions and need no KIP; changing one of them needs one.

### 4.3 Foundational commitments

These commitments are the reason people adopt krado. The Core Team and the maintainers commit
not to merge any KIP that:

- creates a premine, founders' reward, dev fee, developer tax or any protocol payment to a
  person or group (D7);
- changes the emission curve or the tail emission, except to fix a bug against the specified
  curve;
- makes any coin, output or amount public by default, or adds a transparent pool;
- makes funds or privacy depend on an assumption that a quantum computer breaks;
- adds a party whose permission is needed to transact, mine or prove (checkpoints by a key,
  blacklists, KYC hooks).

Changing this list needs a process KIP accepted **unanimously** by the Core Team and the
maintainers after 90 days of discussion. Anyone who wants such a change is free to fork; that is
the honest way to make it.

## 5. Network upgrades

The spec already says that upgrades activate by height and are announced in advance
(05 §5.12), and that a cryptographic upgrade creates a new pool with a public-value turnstile.
This section fixes the timeline.

- **No fixed schedule.** An upgrade happens when accepted consensus KIPs need one, and several
  are batched together. Monero's six-month schedule became "effectively untenable" and was
  relaxed in 2020; its last mainnet upgrade was in 2022 (Appendix A.1).
- **Timeline** for a mainnet upgrade:
  1. *Feature freeze:* every KIP of the upgrade is *accepted* and merged.
  2. *Testnet release*, with a testnet activation height at least **4 weeks** before the mainnet
     one.
  3. *Mainnet release*, with an activation height at least **8 weeks** after the release; at
     least **6 months** for a pool migration, so that wallets can move funds through the
     turnstile at leisure.
  4. *Announcement*, signed by the release signers, listing what miners, pools, aggregators,
     exchanges and light-wallet node operators must do.
- **No miner signalling.** As in Monero, activation is by height in the released software, and
  the upgrade is adopted by those who run it. A contested change is not merged. If it is merged
  anyway and the users disagree, they run the previous release and the change becomes a fork.
- **Emergency fixes** (an inflation, double-spend or chain-split bug): the security process
  (§6) may ship a release with shorter notice, with a written justification in the advisory.
  Changes that only tighten validity and are needed to stop an ongoing exploit may activate
  immediately on release.

## 6. Security response

### 6.1 Security team

The security team has 3–5 pseudonyms: maintainers, Core members or researchers with a record.
They are appointed and removed by a Core majority and listed in `KEYS` with their age recipients.

### 6.2 Receiving reports

- **Encryption.** Reports are encrypted with **age** to every member's **post-quantum hybrid
  recipient** (`age-keygen -pq`, recipients `age1pq1…`, ML-KEM-768 + X25519). This is the same
  combination as krado's X-Wing KEM (D5). GnuPG does not implement post-quantum OpenPGP
  (RFC 9980); age has post-quantum recipients since version 1.3.
- **Delivery over Tor through the forge** (owner decision 2026-11-13; no separate drop service and
  no e-mail):
  - preferred: the reporter creates a **private repository** under a throw-away forge account,
    uploads the age file and adds the security team's shared account `krado-security` as a
    collaborator; replies are encrypted to a recipient the reporter includes;
  - alternative: an issue in the public repository `krado/security-drop` containing only the
    ASCII-armoured age file (the content stays secret, the fact and time of a report do not);
  - as a last resort, a public issue "security contact request" without any detail.
  The `krado-security` account is held by two members of the security team; its notifications
  are read over Tor.
- The public text is `SECURITY.md` at the repository root.

### 6.3 Handling

1. **Triage.** Acknowledge within **3 days** and assess within **10 days**. Severities:
   - *critical:* loss or creation of funds, a chain split, deanonymisation of many users;
   - *high:* remote crash or exhaustion of nodes, deanonymisation of specific users;
   - *medium*; *low*.
2. **Fix.** The fix is made on a private branch kept by the security team (a private repository
   on the forge visible only to the team, or an encrypted patch series). At least two
   maintainers review it, and are told only what they need to know.
3. **Release strategy.**
   - *Critical consensus bugs:* the fix ships in a release that does not describe it in detail
     until enough of the network has upgraded; then the advisory follows. Monero fixed the 2017
     key-image inflation bug this way, in a point release with a cover story, and disclosed it
     three months later (Appendix A.1).
   - *Non-consensus bugs:* a normal release together with the advisory.
4. **Private warning.** Operators who registered an age recipient with the security team (seed,
   public RPC, pool and aggregator operators, exchanges) may be warned privately a few days
   before the release.
5. **Disclosure.** By default after **90 days** from the report or with the fixed release,
   whichever comes first. Earlier if the bug is exploited in the wild; later, by agreement, for
   fixes that need a network upgrade. The advisory credits the reporter under the name they
   choose.
6. **Supply.** The headers carry the supply counter, and the turnstile bounds what can leave a
   pool (05 §5.12). On any suspicion of inflation, the security team publishes the supply audit
   (the sum of `generated` against the emission curve) with the advisory.

### 6.4 Bounties

Bounties are paid in XKD from the **security fund** (a general-fund wallet, §7.4), by severity,
once mainnet exists. The Core Team sets the amounts in `meta` and publishes them. Before mainnet
there is no coin with value, and the public testnet has no bounties (D22).

## 7. Funding

### 7.1 Sources

There is no protocol funding (D7), and **there are no funds before mainnet**: the project accepts
no donations in any currency until XKD exists, and the work until then is unpaid (§7.5). After
mainnet, development is paid for in **XKD only**, from these sources:

- **donations** to the general fund and to individual crowdfunding proposals;
- **contributors' own mining or proving.** The epoch-proof share is a market payment for proving
  work; contributors may run aggregators, and anyone may donate what they earn;
- **retroactive bounties:** donors may pledge amounts for a described result, paid on delivery.

### 7.2 Community funding system (CFS)

Modelled on Monero's CCS:

1. **Idea.** A pull request to the `funding` repository adds `proposals/<slug>.md`, stating:
   - the pseudonym and its signing keys;
   - the record (links to previous work);
   - the work, split into **milestones**, each with a checkable deliverable and an amount
     **in XKD**;
   - the payout address (a subaddress or deposit address created for this proposal only);
   - the timeline;
   - what happens to surplus funds (default: the general fund).
2. **Discussion.** At least 7 days, in the pull request and at a community meeting. The
   maintainers (for development work) or the workgroup concerned say whether the work is
   wanted, and the escrows check that the milestones can be checked.
3. **Funding required.** Once a Core majority judges that there is loose consensus, the proposal
   is merged. The two or more Core members who escrow it each create a fresh **deposit address**
   for it, and the addresses are published. Anyone can follow the progress through the published
   full viewing keys (§7.3).
4. **Work in progress.** For each milestone:
   - the proposer posts a signed report;
   - at least two reviewers confirm it, one of them a maintainer for code;
   - the payout is approved and made under §7.3, and its **payment proof** (07 §7.5) is
     published in the ledger.
5. **Completed** or **expired.** A proposal expires after 6 months without a milestone report;
   the remaining funds go where the proposal said.

Amounts are fixed in XKD, as in Monero's CCS, and price changes are the proposer's risk. A
proposal may be amended for later milestones by a new pull request, as CCS proposals were after
strong price moves.

### 7.3 Escrow and quorum

The escrows are **Core members**. krado v1 has **no multisig**: owner types other than a single
key are reserved for later (D11). So funds cannot be held under an on-chain threshold, and the
quorum is enforced by procedure and by public auditing:

- **At least two escrows per proposal.** Each holds its own wallet. Donors may pay either
  address, and each escrow pays the milestones in proportion to what it holds. A lost or
  dishonest escrow loses at most its part.
- **Quorum for every fund movement.** Before any transaction from a fund wallet (a payout, a
  move between wallets, a rotation), the paying escrow **plus at least two other Core members**
  sign an approval in the `funding` ledger, naming the amount, the destination and the reason.
  That is all of Core when it has three members, and a majority when it has four or five.
- **Published full viewing keys.** Every fund wallet's full viewing key (FVK, spec 02 §2.3) is
  published in `KEYS` and in the `funding` repository. Anyone can see every deposit, every spend
  and every balance; the FVK cannot spend. A spend without a prior approval is therefore visible
  at once, and is treated as a loss.
- **Payment proofs.** Every payout is published with its payment proof and a signed ledger entry.
- **Loss disclosure.** Any loss (theft, a lost seed, an unapproved spend) is published within
  **7 days** with what is known. The other escrows pause payouts until it is understood, and the
  escrow concerned is suspended (§3.6). Monero's 2023 CCS loss was disclosed after two months.
- **Caps.**
  - No escrow holds more than the open milestones of its proposals plus 25%.
  - The general fund keeps no more than one year of infrastructure costs plus the bounty reserve
    in any single wallet.
- **Hygiene.** No escrow wallet runs on a machine that also serves anything to the network.
  Monero's drained CCS wallet reportedly sat on a machine that also ran a node.
- **Rotation.** Wallets are rotated yearly and whenever an escrow leaves Core: a new seed, the
  funds moved under the quorum, and the new FVK published.
- **Conflicts.** A Core member's own proposal is escrowed and approved by the other members only.
- **Later.** Once threshold ownership exists in the protocol (a later owner type), escrow moves
  to 2-of-3 or 3-of-5 wallets held by Core members.

### 7.4 General fund

Donations without a purpose go to the general fund, held by two or more Core escrows under §7.3.
It pays for:

- infrastructure (hosting paid anonymously in XKD where possible);
- bounties (the security fund, §6.4);
- audits by AI tools or external reviewers;
- work that nobody crowdfunds but the maintainers want.

Spending needs a `meta` issue approved by a Core majority, then the quorum of §7.3. It is recorded
in the same ledger with payment proofs.

### 7.5 Before mainnet

XKD does not exist until mainnet, and **no other currency is accepted**. The project has no funds
and no donation addresses of its own before mainnet. Contributors, builders, operators and the Core Team
work unpaid; infrastructure costs are borne by whoever runs a service. The funding repository
and its rules are published from the start, so that the first proposals can be opened on the day
mainnet launches. The founders put no coins into any fund (decision F3).

One exception is personal (decision F2 as amended on 2026-12-07): the initial developers publish
their own Monero and Bitcoin addresses in `README.md` for voluntary donations to themselves.
These are not project funds: they are not held in escrow, not recorded in the funding ledger, not
spent under §7.3–§7.4, and they give a donor no claim on the project or on its developers.

## 8. Releases

### 8.1 What exists

`scripts/release.sh` builds the Linux tarballs (and optionally a Windows zip and the light
wallet) reproducibly from a committed tree:

- `--locked`, with `SOURCE_DATE_EPOCH` taken from the commit;
- remapped paths and no debug info;
- sorted, time-stamped archives;
- a `BUILDINFO` with the toolchain, and `SHA256SUMS`.

Two clean builds at different paths on the same host were shown to be bit-identical
(`docs/testing.md`). Reproducibility across hosts depends on the same toolchain: the Rust version
pinned by the project, and the C compiler and system libraries of the host.

To-dos before the first community release (these are not decisions):

- **Pinned build environment.** A documented container image identified by its digest, so that
  builders on different distributions produce identical tarballs. Later, a Guix manifest, as
  Monero and Bitcoin Core use (decision R3).
- **Source tarball.** A `git archive` tarball of the tagged tree in `SHA256SUMS`, so that the
  signatures cover the source with SHA-256 and not only through git's SHA-1 object ids.
- **Verification script**, for users and for the "merged by a listed maintainer" check (§3.3).

**Release identity (D202, owner decision 2026-11-23).** Every verifiable release MUST include
`RELEASE.json` next to the archives. This is a UTF-8 JSON object of at most 4 096 bytes with
exactly three fields, all strings: `tag` (the explicitly selected annotated release tag),
`commit` (its full lower-case hexadecimal commit id), and `version` (the actual committed
package version). Duplicate or unknown fields are invalid. `SHA256SUMS` MUST contain its
SHA-256 along with the complete source archive and binaries, so the existing two signatures
bind the expected release name as well as the bytes. The descriptor MUST NOT contain a hash
of `SHA256SUMS`; it is generated beside the artifacts, not committed with its own commit id.
Its tag and commit MUST equal the requested, verified annotated tag and peeled commit, and
its version MUST equal the committed package version and the version used in archive names.
Archive names use that version and the fixed first ten hexadecimal characters of the commit.
Producer output is deterministic JSON (sorted keys, compact separators, one final LF).
Consumers validate the bounded schema and exact values. Untagged or dirty internal builds
are not verifiable releases. This does not change the key algorithms, contexts, expiry or
quorum requirements, and is not a mechanism for discovering the latest release or proving
independently authenticated history.

### 8.2 Process

1. A maintainer proposes a release in `meta` (version, commit, changelog). The class C rules
   apply to a network-upgrade release.
2. A maintainer signs the tag (`git tag -s`, SSH Ed25519).
3. **Every builder** builds independently from the tag in the pinned environment. Each pushes
   `<version>/<builder>/SHA256SUMS` and its two signatures to the `release-sigs` repository.
   The identical set includes `RELEASE.json` identifying that exact tag, commit and version
   (D202); old dual-signed artifacts under a new classical tag are not a new release.
4. The release is published when **at least 3 builders** have signed **identical** `SHA256SUMS`,
   **at least 2 of them neither Core members nor the tagger**. Any mismatch stops the release
   until it is explained.
5. A Core member uploads the binaries to the onion site; they also go to the mirrors' release
   pages. The release notes list the builders whose signatures are included.

**Testnet releases (D195, owner decision 2026-11-19).** Until independent builders exist, a
testnet release is built reproducibly by the founders on at least two of their own, different
machines; it is published when their `SHA256SUMS` are identical, signed by the founders with both
key types of §8.3. Independent builders add their signatures to `release-sigs` later, as they
appear. For the **mainnet** the rule of step 4 is mandatory without exception.

The Core Team cannot publish a mainnet release on its own, and the builders cannot publish one
without a maintainer's tag.

Users verify the tarball against `SHA256SUMS`, and `SHA256SUMS` against at least 3 builders'
signatures of both kinds from `KEYS` (a testnet release before independent builders exist: the
founders' signatures, D195). Users who can should also rebuild.

### 8.3 Key types

Each builder, maintainer and Core member holds **two** signing keys and signs with both. A
signature set is valid only if both verify.

| key | algorithm | tool | why |
|---|---|---|---|
| classical | **Ed25519** (OpenSSH `ssh-keygen -Y sign`, namespace `krado-release`) | OpenSSH, available everywhere | verifiable by anyone today; the same key signs git commits and tags (git supports SSH signatures, but no post-quantum ones) |
| post-quantum | **SLH-DSA-SHAKE-256s** (FIPS 205), context string `krado-release` | OpenSSL ≥ 3.5 (`openssl pkeyutl -sign -rawin`) | its security rests only on the hash function (SHAKE256), the same family of assumptions as krado itself; it is stateless, so there is no XMSS-style state that a restored backup could reuse; NIST category 5 suits keys that live for years. Signatures are 29 792 bytes, irrelevant next to the tarballs, and signing takes about 1 s |

ML-DSA was not chosen as the post-quantum key: it adds a lattice assumption for no benefit when
signature size does not matter.

RFC 9980 (post-quantum OpenPGP, published 2026) includes SLH-DSA-SHAKE-256s and the mandatory
ML-DSA-65+Ed25519. Once an OpenPGP implementation supports it in a stable release (Sequoia has
announced support; GnuPG has not), the project may move to OpenPGP v6 keys by a process KIP.
Appendix C gives the commands.

Signing keys are created for krado only. They are kept offline: on a machine without network,
or at least encrypted at rest.

## 9. Infrastructure

### 9.1 Inventory

| service | today | after the handover |
|---|---|---|
| project site (`krado-site`, static) | founders' onion service | held by the **Core Team**: run by one Core member and mirrored by another under a second onion address, both listed in `KEYS`; the content is the signed `krado-site` repository |
| forge (§9.2) | — | **Core Team**: one Core member runs it; another holds daily encrypted backups and can take over |
| clearnet mirrors (Codeberg, GitHub) | founders' account, created over Tor | an organisation on each platform with ≥ 2 owner accounts held by different Core members; read-only push mirrors |
| `krado-security` forge account and `security-drop` repository | — | 2 members of the security team |
| chat (§10) | — | **Core Team** (server); moderators appointed by Core |
| seed nodes (`kd_node::seeds`) | empty until launch | ≥ 3 independent operators (not only Core), onion seeds, ≥ 1 with `--archive` (`docs/testnet-launch.md` §4) |
| public RPC bootstrap (`discovery.rs` `BOOTSTRAP_*`) | empty until launch | ≥ 3 independent operators (D136) |
| aggregator overlay seeds | announcement only | ≥ 2 aggregator operators |
| build machine | founders' private server | **not handed over**: every builder uses their own machine |

Seeds and bootstrap lists are not consensus. They change with an ordinary release, by a class-B
pull request. Spreading them over independent operators means that no single group, the Core
Team included, can take the network's entry points away.

### 9.2 Forge

Options:

| option | for | against |
|---|---|---|
| **Forgejo on an onion service** | issues, pull requests, reviews, releases, protected branches and push mirrors in one place; accounts without e-mail; usable in Tor Browser, mostly without JavaScript; free software, self-hostable, exportable | a large web application to keep patched; spam and abuse to moderate; an exploit of the server could reveal its location unless it is isolated |
| read-only git (e.g. `git daemon`, or static `stagit` pages on the onion site), with patches through the mirrors | a tiny attack surface | all collaboration happens on the clearnet mirror, under that platform's rules, and is lost if the account is suspended |
| a clearnet platform only (GitHub/Codeberg) | reach, CI, familiarity | accounts created over Tor are routinely flagged or blocked; terms of service; not Tor-only |
| peer-to-peer git (e.g. Radicle) | no server to seize | a small user base; its Tor support and review workflow are less mature; to evaluate later |

**Chosen (I1): Forgejo on an onion service as the canonical forge, with read-only push mirrors on
Codeberg and GitHub.** The mirrors have issues disabled, and a README pointing to the onion forge
and to `KEYS`.

- **Isolation.** It runs in a VM whose only network path is Tor (Whonix-style), so that a
  compromise of the application does not reveal the host's address. The onion service has
  `HiddenServicePoWDefensesEnabled`. Registration is open with Forgejo's image captcha, and
  switches to manual approval under spam.
- **The forge is replaceable.** Authority lies in the signed commits, tags, `MAINTAINERS`, `KEYS`
  and `release-sigs`, not in the server. Every maintainer keeps full clones. Issues and pull
  requests are exported weekly through the Forgejo API into a signed archive in `meta`.
- **Pull requests that arrive on a mirror anyway** are re-opened on the forge by a maintainer.
- **Repositories:** `krado`, `krado-lite`, `krado-site`, plus `meta` (meetings, organisation),
  `funding` (CFS) and `release-sigs`.

### 9.3 Keys of services: rotate, never pass on

- **Generating keys.** Every onion key, account and wallet is generated by the Core member who
  runs or backs it up. Each service has one running holder and one backup holder, both Core
  members. When a Core member leaves (§3.2), every key they held or backed up is regenerated by
  the remaining members.
- **Moving an onion service.** When an onion service moves, the old address publishes a notice
  pointing to the new one for a transition period (e.g. 3 months), signed by the leaving holder
  and by a Core majority, and is then shut down. Copies of the old key are worthless once users
  follow `KEYS`.
- **Mirror accounts.** Successors create their own accounts over Tor and are made owners of the
  organisation. Leaving owners are removed. No password is passed on.
- **Seed and bootstrap entries** change by release (§9.1).

### 9.4 Name, trademark, domain

There is no registered trademark and no domain: registering either needs an identity. The
project's identity is its keys. *A krado release is a release signed according to `KEYS`*, and
the site says so. Anyone may fork and use the name; users tell the projects apart by their keys.
This is weaker than Monero's arrangement against impostors, and stronger against coercion of a
trademark holder.

## 10. Communication and meetings

- **Asynchronous first.** Discussions happen in forge issues and pull requests. The `meta`
  repository holds meeting agendas and logs, Core decisions, organisational issues and
  proposals for workgroups.
- **Chat over Tor (C1).** An IRC server on an onion service (e.g. Ergo, which supports Tor) held
  by the Core Team, optionally bridged to Matrix. Channels: `#krado-dev`, `#krado-research`,
  `#krado-community`, `#krado-builders`. No phone numbers and no e-mail verification.
- **Meetings (C2).** A **dev meeting** and a **research meeting** every two weeks, and a
  **community meeting** monthly, at alternating UTC times. While there are few participants,
  everything is monthly. The agenda is a `meta` issue opened at least 3 days before, and the full
  log is posted to the issue within 24 h. Decisions taken in a meeting are only proposals until
  they are confirmed in the issue or pull request concerned after 72 h.
- **Research.** The research meeting and the `research` label take over:
  - the open questions of spec 08 §8.6;
  - parameter tuning on the testnet;
  - the external check of A-Q3 (D141), which gates mainnet;
  - AI and external reviews.
- **Workgroups.** Self-organised groups, for example seed and aggregator operators, the light
  wallet, the site and documentation, research, translations. Each has an issue label and, where
  useful, its own repository with its own maintainers. A workgroup decides its own matters;
  anything that touches the spec goes through a KIP.
- **Announcements.** Posts on the onion site and its Atom feed, signed by the release signers and
  copied to the mirrors' release pages.

## 11. Mainnet launch

The **successors launch mainnet**, not the founders (decision G3). The launch procedure (D15,
spec 05 §5.11, `docs/testnet-launch.md`) is run by the Core Team and the maintainers as a class-C
release:

- the parameters (`GENESIS_TIME`, `H_btc`, `T_A`) are proposed in a KIP;
- the release is built and signed per §8;
- the seeds are run by independent operators per §9.

Mainnet stays gated on what the spec and `docs/state-of-project.md` require, among them the
external check of A-Q3 (D141). The funding process (§7) starts with mainnet.

## 12. What the founders do before leaving

The founders leave **after the testnet launch and one release cycle run by the successors, before
mainnet** (decision G3). Until then they act as the interim Core Team and interim maintainers.
The limits of §3.1 do not apply to them, and they appoint successors as described below (decision
G2).

### Before publication

- [ ] Turn this document into KIP-0001.
- [ ] Add `MAINTAINERS` (the founder pseudonym as interim Core member and maintainer, with an end
      date), `KEYS`, `CONTRIBUTING.md`, `SECURITY.md`, and `kip/` with KIP-0001 and the template.
      Do the to-dos of §8.1: the pinned build environment, the source tarball and the
      verification script.
- [ ] Create the founder's signing keys (Ed25519 + SLH-DSA) with a published **expiry date** (the
      planned end of the handover), and the interim security team's age recipients.
- [ ] Set up Forgejo (with the `krado-security` account and `security-drop` repository) and the
      site as onion services, and create the mirror
      organisations over Tor.
- [ ] Publish the three repositories with fresh history (no personal data, UTC timestamps, no host
      names or IP addresses), together with `meta`, `funding` (the rules, an empty ledger, and
      the statement that no funds exist before mainnet) and `release-sigs`.
- [ ] Write a short, honest "state of the project" page: what is done, what is not audited, the
      open questions, the mainnet gates, and the parts that need help.

### Handover period (from publication)

- [ ] **Builders.** Recruit at least 3. The first release must be reproduced and signed by at
      least two who are not founders.
- [ ] **Operators.** Recruit at least 3 seed and public-RPC operators and at least two aggregator
      operators for the testnet, and launch the testnet with them.
- [ ] **Maintainers.** Review and merge contributors' pull requests under the §3.3 rules, so that
      the first maintainers build a record. Nominate them as soon as they qualify. If nobody has
      six months of history yet, appoint up to **three interim maintainers** with a shortened
      record; they are confirmed or replaced by the normal rule after six months.
- [ ] **Core Team.** Appoint the first Core Team of **3–5** from the most active contributors
      (the 12-month eligibility is waived for this first appointment). Each member generates
      their own keys and takes over services and future escrows under §9.3. The appointment is
      confirmed after six months by the joining rule (§3.2), with the maintainer veto.
- [ ] **Security team.** Have the new Core Team appoint it, and hand open security matters over
      encrypted.
- [ ] **Trial run.** The successors run one full release cycle (tag, independent builds,
      signatures, publication) and a testnet upgrade without founder help.

### Exit

- [ ] **Successors in place.** Their keys are in `KEYS`, their onion services are live, they own
      the mirror organisations, and the founders' services are shut down after the transition
      notice.
- [ ] **Final statement.** Publish it signed by the founder keys and by every Core member and
      maintainer. It lists the successors and their keys, retires the founder keys, and states
      that **any later message signed by a founder key is void**, because founder keys can be
      stolen or coerced.
- [ ] **Founder pseudonym retired.** Remove it from `MAINTAINERS` (emeritus) and from `KEYS`
      (retired). Delete the founder private keys, onion keys and account credentials.
- [ ] **Do not return under the founder pseudonym.** Anyone may later contribute again under a new
      pseudonym, with no special standing.

## 13. Owner decisions (2026-11-13)

Every decision below was taken by the owner on **2026-11-13**. "As proposed" means the option
recommended in the draft of this document. G1 and F2 differ from the draft.

| # | question | decision |
|---|---|---|
| G1 | Organisational model | **A Core Team of 3–5, Monero-style** (changed from the proposed maintainer set without a core team). Core holds the infrastructure keys and the fund escrows, settles disputes, and appoints the maintainers and the security team. Functions stay separated where that reduces key-person risk: the release builders are independent of Core, and the security team may overlap with Core. Monero's weak points are addressed by a published roster, a quorum for fund movements and loss disclosure (§3.2, §7.3). |
| G2 | Bootstrap | As proposed: the founders act as the interim Core Team and maintainers, appoint the first Core Team and up to three interim maintainers, all confirmed after six months (§12). |
| G3 | When the founders leave | As proposed: **after the testnet launch and one release cycle run by the successors, before mainnet; the successors launch mainnet** (§11, §12). |
| G4 | Merge classes, approvals, waiting times | As proposed (§3.3). |
| G5 | Foundational commitments | As proposed: adopted; changing them needs unanimity and 90 days (§4.3). |
| U1 | Network upgrades | As proposed: when needed, with at least 8 weeks' notice (at least 6 months for a pool migration), and no fixed schedule (§5). |
| R1 | Release signing keys | As proposed: Ed25519 (OpenSSH) and SLH-DSA-SHAKE-256s (OpenSSL), both required (§8.3). |
| R2 | Builder threshold | As proposed: at least 3 identical signed `SHA256SUMS`, at least 2 of them neither from the tagger nor from Core members (§8.2). |
| R3 | Build environment | As proposed: a container pinned by digest now, Guix later (§8.1). |
| S1 | Security contact | **Changed:** age post-quantum recipients, delivered through the forge (a private repository shared with `krado-security`, or an armoured file in `security-drop`); no separate drop service and no e-mail (§6.2). |
| S2 | Embargo | As proposed: 90 days by default, shorter if the bug is exploited (§6.3). |
| F1 | Escrow | As proposed: at least 2 escrows per proposal, published full viewing keys, payment proofs and caps. With G1, the escrows are Core members and every movement needs the Core quorum (§7.3). Direct donations and retroactive bounties are also allowed. |
| F2 | Funding before mainnet | **None, and no XMR** (changed from the proposal). Funding is in XKD only, after mainnet, through the CFS. Until then the work is unpaid (§7.5). Amended 2026-12-07: the initial developers may publish personal XMR and BTC addresses for voluntary donations to themselves; these are not project funds (§7.5). |
| F3 | Founders' coins in the funds | As proposed: none. |
| I1 | Forge | As proposed: Forgejo on an onion service, with read-only mirrors (§9.2). |
| I2 | Mirrors | As proposed: Codeberg and GitHub. |
| I3 | Secrets of services and accounts | As proposed: rotated, never passed on (§9.3). |
| C1 | Chat | As proposed: the project's own IRC server on an onion service, with an optional Matrix bridge (§10). |
| C2 | Meeting cadence | As proposed: dev and research meetings every 2 weeks and a monthly community meeting; everything monthly while there are few participants (§10). |

---

## Appendix A. How other projects do it

Researched in November 2026, from the projects' own pages where possible. Statements marked
*(secondary)* rest on press or other third-party sources; *(unverified)* ones could not be
confirmed.

### A.1 Monero

**Core team.** The Core Team "manages infrastructure where centralization can't be avoided
(domains, website, GitHub repositories)" and acts as mediator. It is closed ("not possible to
join unless invited") and unpaid ([workgroups](https://www.getmonero.org/community/workgroups/)).
It took the project over from the original launcher in 2014
([about](https://www.getmonero.org/resources/about/)).

Its powers:

- it escrows the CCS and has "the final decision for all disputes"
  ([CCS](https://ccs.getmonero.org/what-is-ccs/));
- it spends the general fund at its discretion
  ([2019 post](https://getmonero.org/2019/12/03/core-team-general-fund.html));
- it "manages the set of Maintainers"
  ([CONTRIBUTING](https://github.com/monero-project/monero/blob/master/docs/CONTRIBUTING.md)).

There is no published roster. The last list of who holds what is a 2019 post, which spreads
servers, CDN, domains, release signing and the general-fund wallet over about four people
([technical responsibilities](https://getmonero.org/2019/12/16/technical-responsibilities-update.html)).

Core's role shrank over time:

- in 2019 the lead maintainer stepped back "to further decentralise" (same post);
- in 2023 he resigned from Core ([meta #922](https://github.com/monero-project/meta/issues/922));
- before resigning, he proposed to disband Core into six self-assembling workgroups (general
  fund, CCS, IP/DNS, servers/CDN, git, community channels), because one trusted group could
  "hijack the domain, and serve up malicious Monero downloads". The proposal is still open, with
  no decision ([meta #921](https://github.com/monero-project/meta/issues/921)).

**Maintainers and merging.** The contribution rules are adapted from ZeroMQ's C4
([CONTRIBUTING](https://github.com/monero-project/monero/blob/master/docs/CONTRIBUTING.md)):

- everything arrives as a pull request;
- maintainers "SHOULD NOT merge their own patches" unless two contributors approved;
- maintainers "MUST NOT merge pull requests in less than 168 hours (1 week) unless deemed urgent
  by at least 2 Maintainers";
- disagreement is expressed by a competing patch, not by blocking.

The README is looser: small changes "may be merged in immediately"
([README](https://github.com/monero-project/monero/blob/master/README.md)). Decisions are taken by
"loose consensus", with no vote. The people who actually merge have changed over the years. In
2026 the merge commits are made by tobtoht
([commits](https://github.com/monero-project/monero/commits/master)); no announcement of that
change was found *(unverified)*.

**Releases.**

- A release branch is cut about three months before a scheduled upgrade (README).
- Builds moved from Gitian ([gitian.sigs](https://github.com/monero-project/gitian.sigs)) to
  Guix. Builders attest with their GPG keys in `guix.sigs`; verification needs "at least one
  other signer", and no minimum number is defined
  ([Guix README](https://github.com/monero-project/monero/blob/master/contrib/guix/README.md)).
- The release `hashes.txt` is signed by one person's GPG key, binaryFate's
  ([verification guide](https://www.getmonero.org/resources/user-guides/verification-allos-advanced.html)).

**Research.** The Monero Research Lab is an open workgroup. Its weekly meetings are logged as
`meta` issues ([meta issues](https://github.com/monero-project/meta/issues)) and it publishes
bulletins ([research lab](https://www.getmonero.org/resources/research-lab/)).

- Large research is funded through the CCS. The FCMP++ research proposal (2 000 XMR) lets two
  researchers pick the auditors, subject to "a general agreement within MRL"
  ([proposal](https://ccs.getmonero.org/proposals/fcmp++-research.html)).
- The switch from Seraphis to FCMP++ was announced by its researcher, not decided by a vote
  ([blog](https://getmonero.org/2024/04/27/fcmps.html)).

**CCS.**

- A proposal is a merge request to `ccs-proposals`, discussed there and at community or dev
  meetings ([CCS](https://ccs.getmonero.org/what-is-ccs/)).
- "After the Core Team has determined that the community has reached loose consensus, the MR is
  merged, and funding begins" (same page).
- Funds are paid per milestone; leftovers go to the general fund (same page).
- Stages: Ideas → Funding Required → Work in Progress → Completed
  ([CCS](https://ccs.getmonero.org/)). Amounts are in XMR.

**General fund.** It is fed by donations and administered by Core. Reports were promised
quarterly in 2019 but appeared irregularly
([2020](https://web.getmonero.org/2020/06/30/gf-transparency-report.html),
[2021](https://web.getmonero.org/2021/06/24/general-fund-2020-2021-report.html)).

**The 2023 CCS wallet loss.**

- On 2023-09-01 the CCS hot wallet was drained of 2 675.73 XMR, its whole balance.
- It was disclosed two months later, the cause was never found, and the general fund covered the
  loss ([incident](https://getmonero.org/2023/11/04/ccs-wallet-incident.html)).
- Only two people held the seed *(secondary,
  [The Register](https://www.theregister.com/2023/11/08/monero_project_developers_announce_breach/))*.
- Proposals for multisig custody are still undecided
  ([meta #926](https://github.com/monero-project/meta/issues/926)).

**Other funders.** The MAGIC Monero Fund, a US non-profit with an elected committee, pays for
audits and fuzzing ([about](https://donate.magicgrants.org/monero/about)).

**Vulnerabilities.** The vulnerability response process
([VRP](https://github.com/monero-project/meta/blob/master/VULNERABILITY_RESPONSE_PROCESS.md)):

- reports by PGP e-mail to two named responders, or through HackerOne;
- acknowledgement within 3 working days, then a response manager;
- the fix on a private hotfix branch, with a point release for HIGH and MEDIUM issues;
- public notice within 3 working days of the patch;
- a 90-day window, after which the researcher may publish;
- bounties in XMR, from donations held by volunteers;
- AI use must be disclosed.

The 2017 key-image inflation bug was patched on 2017-02-21 under the cover of a DoS fix for an
attack that did not exist. It was disclosed on 2017-05-17, after other CryptoNote coins had been
warned ([disclosure](https://www.getmonero.org/2017/05/17/disclosure-of-a-major-bug-in-cryptonote-based-currencies.html)).

**Upgrades.**

- The 2014 policy of consensus changes "every six months on a set schedule" was relaxed in 2020
  to roughly 9–12 months, because six months had become "effectively untenable"
  ([note](https://getmonero.org/2020/09/01/note-scheduled-upgrades.html)).
- The last mainnet upgrade (v16) was in August 2022 (README).
- The FCMP++ upgrade had no date as of May 2026
  ([blog](https://www.getmonero.org/2026/05/10/deprecating-unlock-time.html)).

There is no formal improvement-proposal process. Changes mature in MRL issues and meetings, CCS
proposals, forums and blog posts.

**Meetings and workgroups.** Meetings are announced and logged as issues in `meta`. Dev meetings
lapsed for about two years, until 2024
([meta #1054](https://github.com/monero-project/meta/issues/1054)). The workgroups (community,
development, website, localization, research lab, documentation, malware response, policy, and
others) are open and self-organising
([workgroups](https://www.getmonero.org/community/workgroups/)).

**Name and domain.** Core holds the domains (2019 post). No trademark policy was found; a
stylised "M" mark appears to be registered to a company *(unverified)*.

**Weak points.**

- One person signs the release hashes and administers the general fund.
- Two people held the CCS seed, and two are the security contacts.
- Domains and servers are with a handful of people (sources above).
- Core's membership is undocumented and the fund reports are irregular.
- The reform proposal stalled, merge authority changes silently, and the written rules disagree
  (README against CONTRIBUTING).
- Funding in XMR exposes contributors to price swings.
- A former lead maintainer was prosecuted in 2021–2022 over pre-Monero matters. This had no
  formal effect on governance only because he had already stepped back *(secondary)*. It shows
  why no role may depend on one person.

### A.2 Grin

- No founders' reward; donations go to a general fund.
- RFC 0016 (2020) abolished the core team. Its members formed a council whose "main purpose … is
  to manage the keys to the Grin General Fund", with "no say in the matters of other teams";
  the other teams self-organise
  ([RFC 0016](https://docs.grin.mw/grin-rfcs/text/0016-simplify-governance/)).
- Funding requests follow a CCS-like RFC.
- In 2025 the councils merged into one with a 4-of-7 multisig fund *(secondary,
  [forum](https://forum.grin.mw/t/resetting-the-community-council-cc-update-new-grin-governance-council-was-created-gcc/11749))*.

Grin shows the alternative that the owner did not choose: narrow key-holder groups and no central
team. Its multisig fund is what krado's escrow should become once the protocol has threshold
ownership (§7.3).

### A.3 Zcash (contrast: company and foundation)

- A protocol dev fund is taken from the block reward. ZIP 1014 split 20% between the company,
  the foundation and grants. Later came a lockbox, and from NU6.1 8% goes to community grants
  and 12% to a coinholder-controlled fund until about 2028
  ([ZIP 1016](https://zcash-zips-qedit.netlify.app/zip-1016)).
- Protocol changes go through the formal ZIP process
  ([ZIP 2001](https://zcash-zips-qedit.netlify.app/zip-2001)).
- The company donated the trademark to the foundation under a mutual-consent agreement
  ([ECC](https://electriccoin.co/blog/electric-coin-co-donates-zcash-trademark-to-zcash-foundation)).
- In January 2026 the company's whole team left after a dispute with its board and formed a new
  company *(secondary,
  [The Block](https://www.theblock.co/post/384737/zcash-developers-form-new-company))*.

Legal entities bring accountability and money, but they also become points of capture and
failure. krado can have neither an entity nor a dev fund (D7).

### A.4 Bitcoin

- A small set of maintainers merge after Concept/Approach ACK/NACK review; a NACK must give
  reasons ([CONTRIBUTING](https://github.com/bitcoin/bitcoin/blob/master/CONTRIBUTING.md)).
- Consensus changes "must be preceded by extensive mailing list discussions and have a numbered
  BIP" and need "widely perceived technical consensus" (same file).
- Many independent builders sign the Guix `SHA256SUMS` of every release in `guix.sigs`; builder
  keys are added by pull request ([guix.sigs](https://github.com/bitcoin-core/guix.sigs)).
- There is no foundation. Developers are funded by independent grant-makers
  ([Brink](https://brink.dev/donate), [OpenSats](https://opensats.org/blog/more-for-core),
  [overview](https://b10c.me/funding/)).
- Soft forks are activated by released software, after long debates over activation methods.

### A.5 Lessons applied in this document

1. **A Core Team, but not an opaque one.** Monero's Core is closed, has no published roster, and
   its reform (#921) stalled. krado's Core Team has a published roster, written rules for joining
   and leaving, a maintainer veto and recall, and narrow duties: §3.2.
2. **A signed roster of roles and keys**, changed only through a recorded process: §3.1.
3. **No single-holder or hot-wallet treasury.** At least two escrows, a Core quorum for every
   movement, published viewing keys, and losses disclosed within days: §7.3.
4. **Releases need several identical independent builds** (as in Bitcoin), and the builders are
   independent of Core. Several signers, post-quantum keys: §3.5, §8.
5. **A written proposal process tied to the spec**, because pseudonyms cannot declare consensus on
   personal authority: §4.
6. **One set of merge rules, with waiting periods, in one place:** §3.3.
7. **Meetings logged in a repository reachable over Tor**, at a cadence that can be kept: §10.
8. **The security process exists before the testnet**, with fixed deadlines and encryption to
   several responders: §6.
9. **Funding in the native coin**, with milestones and several escrows, and only once the coin
   exists: §7.
10. **No dev fund and no legal entity.** Zcash shows the cost of both: §1, §4.3.
11. **Site, onion addresses and accounts are security-critical.** Each has a running holder and a
    backup holder, keys are rotated when people leave, and the project's identity is its keys:
    §9.
12. **People leave.** Every role has a backup, inactivity rules and removal rules, and the
    founders hand over explicitly: §3.2, §3.4, §12.

### Further sources for the tools named in §6 and §8

- Post-quantum OpenPGP: [RFC 9980 / draft-ietf-openpgp-pqc](https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/);
  Sequoia's announcement ([blog](https://sequoia-pgp.org/blog/2025/11/15/202511-post-quantum-cryptography/)).
- SLH-DSA in OpenSSL 3.5 ([EVP_SIGNATURE-SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/),
  [openssl-pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)).
- age post-quantum recipients (`age1pq1…`, ML-KEM-768 + X25519): [age(1)](https://man.archlinux.org/man/age.1.en.txt).

## Appendix B. KIP template

See §4.1.

## Appendix C. Signing commands

Key creation (once per builder; keep the private keys offline):

```sh
ssh-keygen -t ed25519 -f krado-release-<name> -C <name>
openssl genpkey -algorithm SLH-DSA-SHAKE-256s -out krado-release-<name>.slh.pem
openssl pkey -in krado-release-<name>.slh.pem -pubout -out krado-release-<name>.slh.pub
```

Signing a release's `SHA256SUMS`:

```sh
ssh-keygen -Y sign -f krado-release-<name> -n krado-release SHA256SUMS      # SHA256SUMS.sig
openssl pkeyutl -sign -rawin -inkey krado-release-<name>.slh.pem \
    -pkeyopt context-string:krado-release -in SHA256SUMS -out SHA256SUMS.<name>.slh
```

Verifying (`allowed_signers` lines `<name> namespaces="krado-release" ssh-ed25519 AAAA…`, built
from `KEYS`):

```sh
ssh-keygen -Y verify -f allowed_signers -I <name> -n krado-release \
    -s SHA256SUMS.sig < SHA256SUMS
openssl pkeyutl -verify -rawin -pubin -inkey <name>.slh.pub \
    -pkeyopt context-string:krado-release -in SHA256SUMS -sigfile SHA256SUMS.<name>.slh
```

Checked with OpenSSL 3.5.9: a 29 792-byte signature, ≈ 0.9 s to sign; a signature made with the
context string does not verify without it. Security-team recipients: `age-keygen -pq -o
security-<name>.key` (age ≥ 1.3) prints the `age1pq1…` recipient for `KEYS`.
