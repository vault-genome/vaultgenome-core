# Release procedure

How a maintainer makes a release: the checks before the tag, the tag, what
`.github/workflows/release.yml` does with it, and the checks after it. What a
release carries, and what each check proves, is in
[Supply chain](../security/supply_chain.md).

## 1. Before you begin

1. The gate is green on the commit that you will tag. It runs on every push to
   `main` ([CI and security policy](../doctrine/ci-security-policy.md), §1).
2. The draft of the release notes names every rule, every invariant and every
   dependency that changed since the tag before.
3. You hold a key that can sign the tag, and its public half is pinned on the
   default branch: an SSH key as a line of `.github/allowed_signers`
   (`<principal> ssh-ed25519 AAAA…`), or an OpenPGP key in
   `.github/release-signing-keys.asc`.

Pushing any tag of the form `v*.*.*` starts the workflow, and nobody has to
approve it. The review comes before, on the pull requests. Who may push a tag is
a permission of the repository.

## 2. Checks before the tag

| Check | Command | Passes when |
| - | - | - |
| Nothing uncommitted | `git status` | the tree is clean |
| The gate, locally | `make vault-gate` | `vault-gate: PASS`. The doctrine tests (`make test-doctrine`) and the policy on dependencies (`make dep-allowlist`, `make dep-depth`) are in it |
| What it leaves out | `make test-integration && make verify-reproducible` | both exit 0. osv-scanner runs in CI alone |
| The FIPS build | `make build-fips && ./bin/sagvd-fips version` | the line ends `fips140=on module=v1.0.0 enforced=false`, and `go version -m bin/sagvd-fips` shows `GOFIPS140=v1.0.0-…` ([ADR 0030](../adr/0030-the-fips-140-3-build.md)) |
| The SBOM | `make sbom` | `dist/sbom.spdx.json` is there and not empty |
| The Python distribution | `scripts/build_python_dist.sh dist` | two builds are the same bytes, and `version` in `pyproject.toml` is the tag without its `v` |
| The operator's pages | read `docs/operator/` against the code | every command, flag and path is there. `make test-integration` holds the commands to the programs (`TestOperatorPages`) |
| The release before, beside this one | `make test-upgrade UPGRADE_FROM=<its tag>` | exit 0: an authority and its workers, a standby, a fleet and their custodians work with that release's programs on some of the machines ([08](08_upgrading.md#one-machine-after-another)). It takes two and a quarter hours |
| What AMD has published | `make bulletins-fresh` | AMD's bulletins and revocation lists were read in the last fourteen days. [The floors](../compliance/sev-snp-tcb-floors.md#how-to-refresh) say how to read them again |
| The button on Azure | raise the default of `release` in `deploy/azure/make-template.sh`, and run it | `azuredeploy.json` names the new release, and `make deploy-templates` passes |
| The button on AWS | raise the default of `Release` in `deploy/aws/make-template.sh`, and run it | `template.json` names the new release, and `make deploy-templates` passes. It is published after the release (§5.10) |

## 3. The tag

A tag is `vMAJOR.MINOR.PATCH`, and signed:

```bash
git tag -s vX.Y.Z -m "<the release in one line>"
git push origin vX.Y.Z
```

The workflow checks the signature first. It reads the keys from the default
branch, never from the tagged tree, which whoever pushed the tag controls. A tag
that is not signed, or signed by another key, makes no release.

## 4. What the workflow does

| Item | What is done | What stops the release |
| - | - | - |
| 0 | The jobs `apps` (`.github/workflows/apps.yml`) build `vgconsole` on a machine of each system, pack it as an application, install it as a person does, open it, watch it and take it off. Then they try the packages on Windows on Arm, a later Ubuntu, an older macOS and a Mac with Apple silicon | an application that is not made, or does not run |
| 1 | The tag's signature is checked | a tag no pinned key signed |
| 2 | Go 1.27.5 is set up, the version in `go.mod` | AMD's word read more than fourteen days ago |
| 3 | `make build build-fips build-cross` and `make verify-reproducible`, with `VERSION` the tag, `COMMIT` the full commit and `SOURCE_DATE_EPOCH` its time | two builds that differ; a `-fips` program that does not name its module; a program for another platform than its file name says; an application with another `vgconsole` inside than the one built here |
| 4 | The worker package and the Python distribution are each packed twice and compared. `checksums-<tag>.txt` lists the SHA-256 of every artifact. `syft` writes an SBOM for each | a second pack that differs; a `version` in `pyproject.toml` that is not the tag's |
| 5 | `cosign sign-blob` signs each artifact, each SBOM and the list, without a stored key: a signature, a certificate, and a Sigstore bundle with both and the log entry | |
| 6 | The files go to the GitHub release, one after another: eight for each artifact and four for the list. The names come from the lists of the build | a file that was named and not built, or signed and not named, or that is not on the release afterwards |
| 7 | The SLSA generator writes the provenance of every artifact and of the list | |
| 8 | The job `images` packs `sagvd`, `acp-compute` and their `-fips` variants into four images, compiles nothing, pushes them to `ghcr.io/vault-genome/`, signs each by its digest, attests its SBOM, and adds `images-<tag>.txt` | a program whose signature does not verify under this workflow on this tag |
| 9 | The SLSA generator for containers writes the provenance of each image to the registry | |
| 10 | The job `pypi`, on a final tag alone, publishes the wheel and the sdist to PyPI by trusted publishing: PyPI takes the identity of this repository, `release.yml` and the environment `pypi`, and no token is stored | a file whose signature does not verify |
| 11 | The job `latest`, on a final tag alone, makes the release the latest one, which `deploy/*/deploy.sh` takes without `--tag` | a file or an image without its provenance |

- GitHub has few Macs with Apple silicon, and ends a job that has waited a
  quarter of an hour for one. Run the failed jobs again:
  `gh run rerun --failed`.
- An image that is pushed for the first time makes a package, and the package
  may be private: an anonymous pull is answered 403. An owner of the
  organization makes it public once, in the package's settings (Change
  visibility, Public). Where that is greyed out, the organization has to allow
  it first: Organization settings, Packages, Package creation, Public.
- The publisher is set up once on PyPI: owner `vault-genome`, repository
  `vaultgenome-core`, workflow `release.yml`, environment `pypi`. A required
  reviewer on that environment is an approval before the upload.

`TestInvariant_11_SupplyChainAttested` fails when `release.yml` no longer names
`syft`, `cosign`, the generator of SLSA, `verify-tag`, one of the programs or the
worker package.

### 4.1 Rehearsal after a change to release.yml

A pull request cannot try `release.yml`, which runs on a tag alone. After every
change to it, or to an action that it pins, push a signed tag `vX.Y.Z-rcN` on
the merge commit first. It goes the same way as a release, but:

- its GitHub release is a pre-release and never the latest, which is the one
  that `deploy/*/deploy.sh` takes without `--tag`, from a checkout at no tag
- nothing goes to PyPI, which cannot take a version back

Check it as in §5. Then delete its GitHub release and keep the tag: the Go
module proxy may have served it, and a tag that was public is never moved or
deleted.

## 5. Checks after the release

Work on a clean machine, not on a developer's. Two kits do most of it, and keep
a record:

| Kit | What it does |
| - | - |
| `scripts/hardware-test/release-deploy/run.sh <project> vX.Y.Z` | §5.1 to §5.4 and the tag of §5.6, then runs the release on an AMD SEV-SNP machine |
| `scripts/hardware-test/release-deploy-images/run.sh <project> vX.Y.Z` | §5.5, then runs the images on an AMD SEV-SNP machine |

[The record of 0.16.0](https://github.com/vault-genome/evidence/blob/main/releases/v0.16.0.md)
shows what they find.

### 5.1 The checksums

Download every file of the release, and check the list's signature (§5.2) and
then the files:

```bash
sha256sum -c checksums-vX.Y.Z.txt
```

### 5.2 The signatures

For the list, every artifact and every SBOM, by the signature and the
certificate:

```bash
cosign verify-blob --signature sagvd.sig --certificate sagvd.cert \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sagvd
```

And by the bundle, with the network denied, as a site without a route does it
([air gap](runbooks/air_gap.md)):

```bash
cosign verify-blob --new-bundle-format --bundle sagvd.sigstore.json --trusted-root trusted_root.json \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sagvd
```

`cosign initialize` leaves the trusted root in
`~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`. Do not
use `--offline`: cosign 2.6.5 still asks the TUF mirror with it.

### 5.3 The provenance

For the list and every artifact:

```bash
slsa-verifier verify-artifact sagvd --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/vault-genome/vaultgenome-core --source-tag vX.Y.Z
```

### 5.4 Rebuild from the tag

Any host will do, with the version of Go that the tag's `go.mod` names and
Python 3.12. Take a git checkout and not an archive, because the programs carry
the commit:

```bash
git clone https://github.com/vault-genome/vaultgenome-core.git && cd vaultgenome-core
git checkout vX.Y.Z
GOOS=linux GOARCH=amd64 make build build-fips build-cross VERSION=vX.Y.Z COMMIT=$(git rev-parse HEAD)
sha256sum bin/{sagvd,acp-compute,acpctl,acp-bootstrap,acp-keygen}{,-fips} bin/*-{linux,darwin,windows}-*
# the wheel and the sdist, with their hashes
scripts/build_python_dist.sh dist
# the worker package
tar --sort=name --mtime="@$(git log -1 --format=%ct)" --owner=0 --group=0 --numeric-owner \
  --exclude='__pycache__' --exclude='.pytest_cache' -C workers -cf - genome | gzip -n | sha256sum
```

Every hash equals the one in the list. `tar` and `gzip` must be GNU's; on macOS
take both from Homebrew. Where a program differs, compare first what it was
built with: `go version -m <file>`. The disk image for macOS and the installer
for Windows cannot be rebuilt to the same bytes: they carry the time they were
made.

### 5.5 The images

For each of `sagvd`, `acp-compute`, `sagvd-fips` and `acp-compute-fips`, by the
digest in `images-vX.Y.Z.txt`, which is signed like the other files. Work
without a login to the registry, so that a private package shows itself (§4,
item 8):

```bash
cosign verify ghcr.io/vault-genome/sagvd@sha256:… \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson ghcr.io/vault-genome/sagvd@sha256:… \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
slsa-verifier verify-image ghcr.io/vault-genome/sagvd@sha256:… \
  --source-uri github.com/vault-genome/vaultgenome-core --source-tag vX.Y.Z
```

The program inside is the released one: `docker create` the image, `docker cp`
`/usr/local/bin/sagvd` out of it, and compare its SHA-256 with that of `sagvd`,
or of `sagvd-fips` for the `-fips` image. The path inside is the same in both.

### 5.6 The tag, and the FIPS variants

```bash
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag vX.Y.Z
./sagvd-fips version
```

The line ends `fips140=on module=v1.0.0 enforced=false`, for the other four as
well. On a host, `identity` says the same under `fips140`.

### 5.7 Keep the hashes outside

Write the hashes of the release down where the repository cannot change them. A
tag that is moved later is found by them.

### 5.8 PyPI

```bash
pip download --no-deps vaultgenome==X.Y.Z -d pypi-check
pip download --no-deps --no-binary :all: vaultgenome==X.Y.Z -d pypi-check
```

The SHA-256 of the wheel and of the sdist are those in `checksums-vX.Y.Z.txt`.
The page of the project shows the attestations of `release.yml` on this tag.

### 5.9 Homebrew

`brew install vault-genome/tap/vaultgenome` gives the newest release once its
formula is written, in a checkout of
[`vault-genome/homebrew-tap`](https://github.com/vault-genome/homebrew-tap):

```bash
bin/update-formula.sh vX.Y.Z
```

The script verifies the signed list and takes the hashes from it. Commit the
formula and push it.

### 5.10 The buttons

Publish the template of AWS once the release is out:
`deploy/aws/publish-template.sh --bucket <name>`, and once more with `--check`. The
button on Azure reads `main`: from the merge that names the release until
`release.yml` has ended it names one that is not there yet.

Each kit deploys the release as a person who presses the button does. It
verifies the release, starts the machine, provisions it and runs a gate job.
Then it restarts the machine, submits a second job, verifies the audit log over
both, and deletes what it made.

| Kit | Machine |
| - | - |
| `scripts/hardware-test/gcp-deploy/run.sh <project> vX.Y.Z` | `n2d-standard-4`, AMD SEV-SNP, about twelve minutes |
| `scripts/hardware-test/gcp-deploy/run.sh <project> vX.Y.Z '' tdx` | `c3-standard-4`, Intel TDX |
| `scripts/hardware-test/azure-deploy/run.sh vX.Y.Z` | `Standard_DC4as_v5`, in a resource group of its own |
| `scripts/hardware-test/aws-deploy/run.sh vX.Y.Z` | `m6a.xlarge` in us-east-2, in a stack of its own. A stop and a start, which moves it to another host, take the place of the restart |

The release notes carry the button of Cloud Shell for the tag
(`cloudshell_git_branch=vX.Y.Z`).

## 6. An emergency release

A release for a vulnerability goes the same way, through the gate, the SBOM, the
signatures and the provenance. A program that went around the workflow is not a
release. Besides:

1. The notes name the class of the vulnerability and the versions that have it
   ([`SECURITY.md`](../../SECURITY.md)).
2. Its CVE number is claimed and written down before the release.
3. The notes mark the version before as withdrawn.

## 7. The checklist on one page

```
[ ] The tree is clean
[ ] vault-gate is green in CI on the commit; make vault-gate passes here
[ ] make test-integration and make verify-reproducible pass
[ ] The operator's pages are read against the code
[ ] make test-upgrade UPGRADE_FROM=<the tag before> passes
[ ] make bulletins-fresh passes
[ ] The release notes are written
[ ] pyproject.toml says X.Y.Z; scripts/build_python_dist.sh dist gives the same bytes twice
[ ] Azure's and AWS's templates name vX.Y.Z
[ ] git tag -s vX.Y.Z; git push origin vX.Y.Z
[ ] release.yml is green
[ ] sha256sum -c checksums-vX.Y.Z.txt over the downloaded files
[ ] cosign verify-blob on the list, every artifact and every SBOM: by the pair, and by the bundle without a network
[ ] slsa-verifier on the list and every artifact
[ ] The rebuild from the tag gives the same bytes
[ ] The four images: signature, SBOM, provenance, and the released program inside
[ ] The tag verifies from outside (§5.6)
[ ] The hashes are written down outside
[ ] PyPI's wheel and sdist have the release's SHA-256
[ ] The formula in vault-genome/homebrew-tap is of vX.Y.Z
[ ] AWS's template is published
[ ] The kits of the buttons pass: Google Cloud on SEV-SNP and on TDX, Azure, AWS
[ ] An emergency: the version before is marked as withdrawn
```

A release is finished when every line is done.
