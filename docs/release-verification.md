# Reproducible releases and verification

This tooling implements the existing release policy of governance §8 and D195. It does not
create identities, private keys, rosters, builder independence, or publication approval.
`KEYS` and `MAINTAINERS`, authentic initial keys, real build results, and the final tested
builder-image digest are still required before publication.

## Expected release identity (D202)

Every verifiable artifact set contains `RELEASE.json`, hashed in its dual-signed
`SHA256SUMS`. Its bounded UTF-8 object has exactly `tag`, `commit`, and `version` string
fields. These match the explicitly requested authenticated annotated tag, its full commit,
the committed Cargo package version and the archive names. Producer bytes are deterministic:
sorted keys, compact separators and one LF. It contains no self-digest or `SHA256SUMS` digest.
Use `scripts/release.sh --tag "$EXPLICIT_TAG" ...` for a release. Its source must contain the
selected annotated tag at HEAD; version comes from committed package metadata, not a latest-tag
heuristic. `release-descriptor.py --repo REPO --tag TAG --commit FULL_OID --version VERSION
--out FILE` produces the same bounded deterministic descriptor without a compiler, and rejects
mismatched tag/commit/version. Final signature authentication remains the verifier's job.
Untagged/dirty internal builds cannot claim a verifiable release descriptor.

This closes a separate replay case from tag aliases: an attacker who can make a genuinely
signed new classical tag at an old commit must not reuse that old tag's unchanged dual-signed
artifact set. Both existing builder signatures now authenticate the expected release label
through the descriptor hash. The verifier still does not discover a latest release or prove
independently authenticated history.

## Source archive

`scripts/release.sh` includes `krado-<version>-<git>-source.tar.gz` in its outer `SHA256SUMS`.
`scripts/source-archive.sh COMMIT PREFIX OUTPUT.tar.gz` can produce it separately without a
Rust build. It exports the **complete committed tree**, not the working tree: no untracked
file or `.git` directory is included. A fresh bare Git context isolates local, global and
system attributes/configuration; `export-ignore` and `export-subst` are disabled, including
committed attributes. Git object integrity is checked before export. Git's commit timestamp,
fixed permissions, and `gzip -n` make the archive independent of the output directory/time.

Public source must therefore be scrubbed in the committed public repository. Export attributes
are not a privacy filter. `--allow-dirty` remains an internal development option: its source
archive contains HEAD only and cannot reproduce uncommitted binary changes. The verifier
rejects artifact names marked `-dirty`.

## Required tools and trust input

The verifier needs Python ≥3.11, Git with SSH signature support (≥2.35), OpenSSH `ssh-keygen`,
and OpenSSL ≥3.5 with **SLH-DSA-SHAKE-256s**. Both signatures are mandatory:

- Ed25519, OpenSSH namespace `krado-release`;
- pure SLH-DSA-SHAKE-256s, context `krado-release`, 29 792-byte detached signatures.

The algorithms and contexts are the owner-approved ones in governance §8.3/Appendix C.
OpenSSL's [SLH-DSA documentation](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)
defines its context parameter and pure-message encoding; the
[pkeyutl manual](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) documents raw-message
verification. There is no fallback to a different algorithm or one signature only.

Obtain the trust input from an already authenticated release/roster or an independently
authenticated Core decision. **Do not take it from the unverified release being checked.**
The following is a tool-specific authenticated subset/export of `KEYS` and `MAINTAINERS`,
not a new normative serialization of those governance files:

```json
{
  "schema": 1,
  "signers": [
    {
      "id": "tagger",
      "roles": ["builder", "core", "maintainer", "founder"],
      "status": "active",
      "not_before": "2026-11-23",
      "expires": "2030-01-01",
      "ed25519": "ssh-ed25519 REPLACE_WITH_AUTHENTIC_BASE64_PUBLIC_KEY",
      "slh_dsa": "keys/tagger.slh.pub",
      "slh_dsa_sha256": "REPLACE_WITH_SHA256_OF_CANONICAL_PUBLIC_SPKI_DER"
    }
  ]
}
```

The example is deliberately unusable until authentic keys and dates replace the placeholders.
Every id is ASCII `[a-z0-9][a-z0-9._-]{0,63}`. Roles are `builder`, `core`, `maintainer` and
`founder`. Status is `active`, `emeritus`, `suspended` or `revoked`; only active keys count.
The UTC date interval is `[not_before, expires)`. Current validity is required: there is no
backdating flag or inferred signing time from an unsigned timestamp. Previously trusted
historic hashes/rosters and expired-key reviews are separate from current-release approval.

Ed25519 public keys have no comment in this export. SLH-DSA public keys are SPKI PEM files
relative to the trust input; the authenticated DER hash binds their contents, so replacing
a neighboring PEM file cannot replace trust. Obtain that public-key hash with:

```sh
openssl pkey -pubin -in keys/tagger.slh.pub -outform DER | sha256sum
```

Duplicate ids, reused Ed25519 keys and reused SLH-DSA keys are rejected. JSON duplicate fields
and unknown schema fields are rejected. The program does not download trust material and has
no signing operation or private-key argument; supply public-key files only.

Published keys in this repository: `keys/initial-developer.slh.pub` is the initial developer's
release-signing public key, SLH-DSA-SHAKE-256s, SPKI PEM; SHA-256 of its SPKI DER (command above):
`daabaf02e3cf534aa6a42b5de43032b61fa11e73e48a02a57b461a86166d57f1`. It is only the SLH-DSA half
of a trust entry: the Ed25519 key, the signed `KEYS` and `MAINTAINERS` entries (roles) and the
validity dates are not published, so no release can be verified with it yet.

## Builder records and verification

`release.sh` publishes the outer `SHA256SUMS` only after its configured checks return
successfully (D220). A failed build or smoke check does not create a signing input. Use a
fresh output directory when an older set exists; the script does not replace it. A skipped
runner or `--no-smoke` is not a passing smoke test. Concurrent builds must use distinct
output and target directories. A configured smoke run checks the complete expected executable
set in private scratch space before reporting a pass (D301). The builder-context export must
claim its own fresh directory; it never extracts into an existing destination (D300).
The inner archive checksums never
authenticate the release: verify the outer signed set and the expected release identity
against independently authenticated trust records before using an archive.

The standalone Lite builder also validates complete Linux glibc ABI versions against the
pinned 2.31 cap (D281) and publishes its completed output directory with an atomic no-replace
move on the Linux build host (D283). A destination created while the build runs is left intact.
Its final artifact staging is under the output parent even when `--work` is on another
filesystem; build logs and intermediate inputs remain under `--work` (D299).
Its Linux host must support pidfds: cleanup signals observed child processes through retained
kernel handles, not reusable numeric PIDs (D285). This is not a substitute for builder isolation.
Both Core verifier passes and the artifact plan consume the exact same frozen builder manifest
bytes, with no second read from the original builder manifest path (D296).
The standalone source-only script likewise requires the Linux atomic no-replace move; an output
path claimed by another invocation is neither replaced nor used as an archive parent (D307).

Each builder directory contains the exact `SHA256SUMS`, `SHA256SUMS.sig` (OpenSSH), and
`SHA256SUMS.<builder-id>.slh`. Produce them with governance Appendix C's commands, on the
offline signing machine. Refer to completed build results in a separate input:

```json
{
  "schema": 1,
  "builds": [
    {"builder": "tagger", "machine": "founder-machine-one", "directory": "results/one"},
    {"builder": "external-a", "machine": "external-machine-a", "directory": "results/external-a"},
    {"builder": "external-b", "machine": "external-machine-b", "directory": "results/external-b"}
  ]
}
```

Directories are relative to that record file. Artifact names are safe single ASCII path
components. Metadata and signatures are bounded regular files; symlinks/special files are
rejected. Every supplied builder's manifest must be byte-identical and both signatures must
verify; an extra mismatch or bad signature is not silently dropped to reach a quorum.

```sh
python3 -I scripts/verify-release.py \
  --trust trusted/release-trust.json --attestations release-sigs/builds.json \
  --artifacts dist/release --repo authenticated-source-clone \
  --tag v0.1.0-testnet.1 --tagger tagger --policy mainnet
```

The default mainnet policy requires ≥3 distinct approved builders, ≥2 of them neither Core
members nor the tagger. It verifies the annotated tag's SSH signature using only the supplied
maintainer key and requires the embedded, authenticated tag name to equal the requested name.
A ref alias cannot relabel a signed old tag. All archive hashes must match. The source tar is
compared in full to a canonical Git export of the verified tagged commit; a PAX comment alone,
a partial pathspec export, or modified contents retaining the comment cannot prove source
identity. Canonical regeneration uses trusted Git commands, never helper code from `--repo`,
and ignores its noncommitted export settings. No downloaded binary is executed and no archive
path is unpacked. A matching Git archive format is required; a representation mismatch fails
closed rather than falling back to the comment.

For the D195 founder testnet exception, use `--policy testnet-founders` with ≥2 distinct build
directories and different machine labels, all signed by approved founders. One founder may
sign results of two owned machines. `--founder-machines-reviewed` explicitly attests that the
records came from different actual machines. Labels, signatures and copied directories cannot
cryptographically prove that fact. The JSON result states this limitation; neither this mode
nor mainnet roster labels prove the humans' independence or authorize publication.

The verifier resolves the requested tag ref once and verifies its immutable annotated tag
object. The authenticated object supplies the commit used for source and descriptor checks
(D227).

### Optional strict history check

`--strict-history-after <full-authenticated-previous-commit>` additionally requires a maintainer
SSH signature on **every intervening reachable commit**, not only the first-parent/merge path.
Use a complete, non-shallow repository with all history available locally; a truncated graph
cannot establish this property. This is intentionally stricter than a possible interpretation of "merged by a maintainer";
it is not a normative resolution of that governance ambiguity. It uses the supplied static
current trust subset, and stops at every `KEYS` or `MAINTAINERS` change. Authenticating signed
roster transitions, historic validity, class C approvals and waiting times remains separate.
Without this option, only the release tag is audited, and `strict_audited_commits` is `null`.

## Pinned builder recipe

`contrib/release/Containerfile` is a **recipe awaiting an actual build and cross-host test**.
Its inputs are pinned in `inputs.lock.json` and `apt-pins.sha256`:

- Debian 13 slim's Linux amd64 image manifest digest (queried from the official
  [image metadata](https://hub.docker.com/v2/repositories/library/debian/tags/13-slim),
  2026-11-23);
- Debian/trixie and security snapshot `20261123T000000Z`, with exact `InRelease` hashes checked
  after APT's signature verification and before package installation. Snapshot freshness checks
  are disabled for this immutable historical snapshot; signature and content checks remain;
- official Rust 1.96.1 archive and target standard libraries, Bootlin 2024.05-1 musl cross
  compilers and llvm-mingw 20261006, each SHA256-checked before extraction or installer execution;
- Debian 11 glibc sysroots from the existing `glibc-sysroot.sh` package hash pins.

The image installs no signing identity. Prepare its small context from committed files only:

```sh
scripts/release-build-context.sh HEAD /new/builder-context
podman build --network=host -f /new/builder-context/contrib/release/Containerfile \
  -t krado-builder /new/builder-context
```

Use an already authorized container runtime/host. These commands do not install one or change
host services. None was run on the shared build server, where no runtime was available. The
base image pin is **not** a tested final builder-image digest: after the build, record and
distribute the resulting OCI manifest digest through authenticated release metadata. Builders
must run that exact tested image by digest, not a mutable tag. Docker's
[digest-pinning guidance](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions)
explains why a tag alone does not identify an environment.

Each builder independently obtains an authenticated source tag. Use the reviewed helper from
an authenticated tool checkout **before mounting anything into the builder**:

```sh
python3 -I /trusted/tools/scripts/prepare-build-source.py \
  --repo /authenticated/source --commit "$FULL_COMMIT" --tag "$EXPLICIT_TAG" --out /run/input
```

`--commit` is a full explicit object ID; `--out` must not exist and must be outside the
original repository, including after resolving destination-parent symlinks. Cargo searches
ancestor directories for configuration: nesting a prepared source under the original checkout
would still inherit ignored source-local `.cargo/config[.toml]`. Direct-host release users must
therefore choose a `TMPDIR` outside that original checkout as well as disjoint from remapped
target/Cargo/toolchain paths. Other host/operator Cargo configuration remains an explicit
environment input; this helper does not claim complete environment hermeticity. This creates only the selected
committed blobs and fresh shallow Git metadata with the same detached HEAD/tree and optional
annotated tag. It copies no source index, configuration, hooks, remotes, parent history,
unreachable objects, ignored/private files or alternates, and applies no checkout filters.
Symlinks and gitlinks are currently rejected; the release tree contains neither. The helper
does not authenticate a tag signature; use the release verifier and authenticated policy for
that separate check. `--check-worktree` compares actual tracked bytes/modes against the tree
without trusting assume-unchanged/skip-worktree flags, and checks extra files with a fresh
index/config rather than running original-checkout status/fsmonitor/filter callbacks. Only
`.gitignore` patterns apply: local `info/exclude` and global ignore settings are intentionally
not trusted, so such extra files can conservatively require internal dirty mode. Exit 3 means
different/missing tracked input or an extra nonignored file.

Mount only this newly prepared directory, never the original source checkout. Do not mount
signing keys, SSH agents, home directories or the private development repo. Independently fetch
Cargo's checksummed registry sources with the pinned Cargo version in the prepared source:

```sh
cargo vendor --locked --versioned-dirs /run/registry-vendor
```

Do this in the prepared committed source. The build itself is offline. Current lock files have
registry/path dependencies. The standalone Lite repository instead pins Git dependencies and
requires its own explicit offline vendor configuration for that canonical source. Give every build new writable `/build` and `/out` directories:

```sh
[[ "$RELEASE_IMAGE_BY_DIGEST" =~ @sha256:[0-9a-f]{64}$ ]] || exit 1
podman run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --userns=keep-id --user "$(id -u):$(id -g)" \
  -v /run/input:/input:ro -v /run/registry-vendor:/registry-vendor:ro \
  -v /run/work:/build:rw -v /run/output:/out:rw \
  "$RELEASE_IMAGE_BY_DIGEST" --tag "$EXPLICIT_TAG" --all-platforms
```

`RELEASE_IMAGE_BY_DIGEST` must be the authenticated final `image@sha256:<64 hex>` reference.
`build-entry.sh` re-materializes `/input` using its trusted image-installed helper, rather than
copying an input checkout. `release.sh` checks actual tracked bytes independently of index flags
and builds clean inputs from another committed-only source directory. Ignored Cargo settings
and local Git metadata cannot become clean source inputs. `--allow-dirty` remains a direct-host
internal diagnostic path with `-dirty` naming and no verifiable release descriptor; tagged
releases require clean tracked inputs. Host compiler/Cargo-home configuration remains an
explicit environment input; the pinned offline image is the controlled environment path.

`build-entry.sh` fixes the source path at `/build/krado` and target/toolchain paths, addressing
the GUI path-dependency limitation of T4. It refuses dirty builds, caller-controlled output
paths and native CPU flavours; the portable defaults are generic/v3. Root and wallet locks
remain enforced by `release.sh`, including the source archive. qemu-user/wine smoke tests do
not replace real ARM/Windows/macOS testing. Apple SDK/macOS and genuine independent builders
remain external prerequisites. A successful same-host recipe build is not a cross-host result.

## Tool tests and remaining evidence

```sh
python3 -I scripts/tests/test_release_integrity.py -v
python3 -I scripts/tests/test_prepare_build_source.py -v
bash -n scripts/release.sh scripts/source-archive.sh scripts/release-build-context.sh \
  contrib/release/build-entry.sh
```

The fixture suite generates and deletes throwaway local keys, verifies real OpenSSL/OpenSSH
success and failures, and never represents those fixture identities as real independent
builders. It covers wrong algorithms/namespaces/contexts, both signatures required, expired or
revoked trust, duplicate keys/identities, manifest and artifact tampering, unsafe paths/symlinks,
source omission/partial export/replaced contents, tag aliases, noncommitted attributes, and
source-repository helper/config isolation. The no-key materializer suite additionally checks
ignored Cargo/private-file exclusion, unreachable/history exclusion, exact HEAD/tag preservation,
assume-unchanged and skip-worktree flags, replacement objects, nonexecution of fsmonitor/clean
filter callbacks, extra input files, nested/aliased output under original Cargo ancestors,
unsafe paths and modes. Actual final image build, two physical founder
machines (testnet exception), and the mandatory independent mainnet builder quorum are not
demonstrated by these tests. Full project gates and independent reviews of the class C release
changes are still required before integration/publication.
