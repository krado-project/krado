# Security policy

krado is experimental and has not passed an external security audit. Do not use it with real value.

This source preview does not announce a verified private reporting channel or an authenticated
set of security recipients. Do not send sensitive details to a public issue or an unverified
contact. The intended process below applies when the project publishes its confirmed reporting
route and keys; see [`docs/governance.md`](docs/governance.md) §6.

## What to report privately

Anything that could let someone:

- create coins, spend a note twice, or spend someone else's notes (consensus, circuit, proofs,
  the epoch proofs and the supply turnstile);
- split the network, stall it, or crash or exhaust nodes, aggregators or wallets remotely;
- link transactions, addresses, wallets or nodes to each other or to IP addresses (wallet
  scanning, Dandelion++, Tor handling, address gossip, RPC);
- recover keys or seeds, or decrypt wallet files;
- make a release binary differ from what its tag builds, or forge a release signature.

Ordinary bugs, usability problems and hardening ideas without a concrete attack go to the public
issue tracker.

## How to report

1. Take the security team's **encryption recipients** from the `KEYS` file (signed release
   asset and onion site). They are post-quantum hybrid [age](https://age-encryption.org)
   recipients (`age1pq1…`, ML-KEM-768 + X25519). Check the file's signatures as for a release.
2. Write the report as plain text: affected component and version (commit or release), impact,
   steps or a proof of concept, and whether and when you plan to publish. Remove anything that
   identifies you or your machine (paths, host names, IP addresses, logs with user names).
3. Encrypt it to **all** listed recipients:
   `age -r <recipient 1> -r <recipient 2> … -o report.age report.txt`
4. Deliver `report.age` only through a private reporting route announced in the authenticated
   public security information. Do not assume that registration or private repositories are
   available on a forge. This source draft does not advertise an unverified submission route.
   If an official public issue tracker is available, a request for private contact must contain
   **no details** about the issue. Never post plaintext vulnerability details or secrets to a
   mirror or public issue tracker.
5. If tools (fuzzers, analysers, AI assistants) found or wrote part of the report, say so, and
   send only findings you have checked yourself.
6. If you want answers over the confirmed private route, include an age recipient of your own
   created for this report. Replies containing nonpublic information will be encrypted.

## What happens next

Reports are handled by the security team: 3–5 pseudonyms appointed by the Core Team (some may be
Core members), listed in the signed `MAINTAINERS` and `KEYS` files.

- Acknowledgement within **3 days**, an initial assessment within **10 days**.
- The fix is prepared on a private branch and reviewed by at least two maintainers.
- Default embargo: **90 days** from the report or until a fixed release is out, whichever is
  first; shorter if the vulnerability is exploited in the wild, longer (by agreement with you)
  for consensus bugs that need a coordinated network upgrade.
- Advisories are published with the fixed release and credit you under the name you choose, or
  not at all.
- Bounties are paid in XKD from the security fund when it holds funds; the amount depends on the
  severity. Before mainnet there is no coin of value and no bounty.

## Supported versions

Only the latest release of each network (testnet, mainnet once launched) receives fixes.

## Safe harbour

Research on your own nodes and wallets, on private devnets and on the public testnet is welcome.
Do not attack other users' nodes or funds, do not degrade the public testnet for others longer
than needed to demonstrate a problem, and do not disclose before the agreed date.
