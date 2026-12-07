# Contributing to krado

krado is developed by pseudonymous volunteers. Nobody needs to know who you are, and nobody
should be able to find out from your contributions. How decisions are made, who merges and how
releases are signed is described in [`docs/governance.md`](docs/governance.md).

## Where things happen

- **Canonical repositories:** the project's Forgejo instance on its onion service (address and
  signing keys in the signed `KEYS` file of the site and of every release). The clearnet mirrors
  are read-only copies; a pull request opened on a mirror is accepted as a fallback and is
  re-opened on the canonical forge by a maintainer.
- **Discussion:** issues on the forge; the `meta` repository for meetings, proposals for funding
  and organisational questions; the project chat (see the site) for quick questions.
- **Security problems:** never in a public issue. Follow [`SECURITY.md`](SECURITY.md).

## Protect your anonymity

- Use Tor (Tor Browser for the forge, `torsocks` or a SOCKS5 proxy for git) for everything
  project related, from your first visit on.
- Use a pseudonym that you use nowhere else. Set it per repository:
  `git config user.name "<pseudonym>"` and `git config user.email "<pseudonym>@users.invalid"`.
- Commit in UTC so that timestamps do not reveal your time zone:
  `export TZ=UTC` in the shell you commit from (git records the offset of the local time zone).
- Do not paste logs, paths, host names, IP addresses, screenshots or files with metadata
  (strip EXIF and document properties). Home directories in paths and user names in logs are the
  most common leak.
- Write in plain English; a distinctive style links accounts.
- Signing commits is optional; signing the commits of a pull request with an SSH key that you
  use only for krado makes your contributions attributable to one pseudonym over time, which is
  what earns review weight and, later, maintainer status.

## Changing behaviour: the specification comes first

The specification in [`spec/`](spec/README.md) is the source of truth.

- **Bug fixes, tests, documentation, tooling, performance** that do not change specified
  behaviour: open a pull request directly.
- **Anything that changes specified behaviour** (consensus, wire formats, wallet formats,
  cryptography, emission, network policy that the spec describes): write a **KIP** (krado
  Improvement Proposal, `docs/governance.md` §4) first. The pull request that implements it
  changes the spec and adds a decision-log entry in `spec/README.md` in the same series.
- Consensus changes (hard forks) follow the upgrade process of `docs/governance.md` §5.

## Pull requests

- One topic per pull request, a series of commits that each build and pass the tests.
- Commit messages: a short imperative subject (`kd-p2p: bound the inventory per peer`), a body
  that says why, and the spec section or decision id if one is involved.
- Run the quality gates before asking for review:
  - `scripts/check-fast.sh` while you work (formatting, clippy with `-D warnings` on the whole
    workspace, the Python reference checkers, tests of the changed crates and their reverse
    dependencies);
  - `scripts/check.sh` (the full gate) before the pull request is marked ready.
- Consensus code: integer-only arithmetic, no panics on untrusted input, canonical encodings
  only. New untrusted-input decoders get a fuzz target (`fuzz/`, `scripts/fuzz.sh`).
- Changes of protocol constants or encodings regenerate the conformance vectors and keep the
  independent Python references (`refimpl/`) in agreement.
- No home-made cryptographic primitives. A new dependency, and every cryptographic one, is listed
  with its reason in [`docs/dependencies.md`](docs/dependencies.md).
- Large or risky changes: open an issue first and say what you intend to do, so that nobody
  spends weeks on something that will not be merged.

## Review and merging

- Anyone may review, and reviews from non-maintainers count: say what you checked
  (`tested`, `read the diff`, `checked against the spec`).
- A maintainer merges once the requirements of `docs/governance.md` §3.3 are met (number of
  approvals by risk class, waiting time, no unresolved objection). Maintainers do not merge their
  own pull requests.
- Maintainers are appointed by the Core Team (3–5 pseudonyms that hold the project's
  infrastructure keys and fund escrows and settle disputes) on the basis of a public record of
  contributions and reviews (`docs/governance.md` §3.2, §3.4). The roster is the signed
  `MAINTAINERS` file.
- Release builders are independent of both: anyone who reproduces releases bit for bit and signs
  them can join the builder list (`docs/governance.md` §3.5, §8). Rebuilding releases is one of
  the most useful things you can do.

## Funding

There is no premine, no founders' reward and no dev fee: nobody is paid by the protocol for
development. Before mainnet the project has no funds and accepts no donations; all work is
unpaid by the project. Voluntary donations to the initial developers personally, at the addresses
in `README.md`, are not project funds. After mainnet, work can be funded in XKD through the community funding process
(`docs/governance.md` §7): proposals with milestones, escrowed by Core Team members and paid
after review.

## Licence

By contributing you agree that your contribution is licensed under the project's licence,
BSD-3-Clause (`LICENSE`), except in directories that state another licence (vendored code,
`contrib/xmrig/`). Contribute only what you have the right to
contribute.
