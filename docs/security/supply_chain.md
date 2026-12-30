# Supply chain

Was the binary you run built from the source you can read, and has nothing been
changed on the way? This page says what a release carries to answer that, and how
to check it. A check needs public infrastructure only: Sigstore's certificate
authority Fulcio, its transparency log Rekor, and the provenance of the SLSA
generator. No server and no signing key of ours has to be trusted.

## What a release carries

Every release is cut from a semver tag (`v*.*.*`) that a maintainer signed with a
key pinned in [`.github/allowed_signers`](../../.github/allowed_signers), and is
built by `.github/workflows/release.yml`.

| Artifact | For |
| --- | --- |
| `sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap`, `acp-keygen` | Linux x86-64 |
| `sagvd-fips`, `acp-compute-fips`, `acpctl-fips`, `acp-bootstrap-fips`, `acp-keygen-fips` | Linux x86-64, on the certified Go Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`; ADR 0030) |
| `acpctl`, `acp-keygen` as `<tool>-<os>-<arch>` | `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64`, `windows-arm64` (`.exe` on Windows) |
| `vgconsole` as `<tool>-<os>-<arch>` | the same five and `linux-amd64` |
| the console as an application | a disk image for macOS, an installer for Windows, a package for Debian and Ubuntu on each of two processors |
| `genome-worker-<tag>.tar.gz` | the worker package |
| `vaultgenome-<version>-py3-none-any.whl`, `vaultgenome-<version>.tar.gz` | the Python distribution |
| `checksums-<tag>.txt` | the SHA-256 of each artifact above, in the format of `sha256sum` |

The binaries are static (`CGO_ENABLED=0`). The daemons are for Linux x86-64 only,
because the hardware they attest with is. Beside each artifact stand:

| File | What it is | Checked with |
| --- | --- | --- |
| `.sig`, `.cert` | a keyless signature and its Fulcio certificate | `cosign verify-blob` |
| `.sigstore.json` | the signature, the certificate and the Rekor entry in one file (a Sigstore bundle, v0.3) | `cosign verify-blob --new-bundle-format --bundle`, with `--trusted-root` and no route |
| `.sbom.spdx.json` | the SBOM, SPDX 2.3 in JSON, made by syft | reading it against `go.mod` |
| `.sbom.sig`, `.sbom.cert`, `.sbom.sigstore.json` | the SBOM's own signature | as the artifact's |

One in-toto file (`*.intoto.jsonl`) holds the SLSA provenance of all artifacts. The
checksums list is signed too, and is in the provenance. For 0.16.0 this makes 268
files from the build and 277 in all.

**Container images.** `ghcr.io/vault-genome/sagvd` (distroless static) and
`ghcr.io/vault-genome/acp-compute` (Python slim with the worker's hash-locked
runtime), each with a `-fips` variant that has its binary at the same path. The image
build compiles nothing: it packs the release's signed binaries, byte for byte. Each
image is signed by digest, with an SPDX SBOM attested to it and a SLSA provenance of
its own. `images-<tag>.txt` among the assets names the four by digest and is signed;
pull by that digest, never by tag.

**The console's applications.** Each is made on a machine of its system
(`.github/workflows/apps.yml`). The `vgconsole` inside is byte for byte the one the
release carries, and the release fails where they differ. The application around it
is not reproducible, because a disk image and an installer carry the time they were
made.

**PyPI.** The `pypi` job publishes the same wheel and sdist on a final tag, under the
workflow's own identity (trusted publishing: no token is stored), after it has
verified both. PyPI keeps the workflow's attestations beside them, and what
`pip download` fetches has the SHA-256 that stands in `checksums-<tag>.txt`.

## SLSA Build Level

Releases are at SLSA Build Level 3.

| Level | Required | How it is met |
| --- | --- | --- |
| L1 | a documented build | `Makefile` and `release.yml` |
| L2 | a hosted build platform | GitHub Actions |
| L2 | authenticated provenance | the in-toto attestation of slsa-github-generator |
| L3 | a hardened build platform | a reusable workflow with an isolated environment |
| L3 | a reproducible build | `make verify-reproducible`, sub-check 18 of the gate |
| L3 | provenance nobody can forge | the generator runs in a job of its own, without access to this repository's secrets |
| L4 | a hermetic build | not met: the build fetches its modules from the network. It is reproducible, not hermetic |
| L4 | review by two parties | `main` takes a change only with the approving review of a code owner, given anew after every push |

## Rebuild it

Two builds of one commit with one version of Go give the same bytes.
`make verify-reproducible` holds this on every change: it builds every binary twice
with `-trimpath`, `-buildid=` and `-s -w`, and compares them.

To rebuild a release, take a git checkout of its tag, because the binaries carry the
tag's version and commit, and the version of Go that its `go.mod` names:

```bash
git clone https://github.com/vault-genome/vaultgenome-core.git && cd vaultgenome-core
git checkout v0.17.1
GOOS=linux GOARCH=amd64 make build build-fips build-cross VERSION=v0.17.1 COMMIT=$(git rev-parse HEAD)
sha256sum bin/sagvd
```

The hash equals the line for `sagvd` in the release's `checksums-<tag>.txt` and the one
in its provenance. The worker package and the Python distribution rebuild too: the
commands are in [Release procedure](../operator/05_release_procedure.md).

## Check a signature

`cosign` and a connection to Rekor are enough:

```bash
BASE=https://github.com/vault-genome/vaultgenome-core/releases/download/v0.17.1
curl -L -O $BASE/sagvd
curl -L -O $BASE/sagvd.sig
curl -L -O $BASE/sagvd.cert
cosign verify-blob \
  --signature sagvd.sig \
  --certificate sagvd.cert \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  sagvd
```

Exit 0 means that:

- `release.yml` of this repository signed the file while it ran on a release tag: not
  a fork, not a pull request, not `main`;
- the signature is in Rekor, where anyone can see it;
- anyone else who downloaded the release can compare their bytes with yours.

**Without a network.** The bundle carries all three in one file, and the trust root
comes as a file too:

```bash
# once, on a connected machine
cosign initialize
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
curl -L -O $BASE/sagvd.sigstore.json
# on the host
cosign verify-blob --new-bundle-format \
  --bundle sagvd.sigstore.json --trusted-root trusted_root.json \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  sagvd
```

The certificate chain, the signed certificate timestamp and the inclusion proof of the
Rekor entry are checked from the bundle, and nothing is fetched. `--offline` does not do
this: on cosign 2.6.5 it still updates the trust root through TUF, and fails without a
route.

**An image.** `cosign verify <image>@<digest>` under the same identity,
`cosign verify-attestation --type spdxjson` for its SBOM, and
`slsa-verifier verify-image` for its provenance.

## SBOM

The SBOM of a binary lists the Go modules linked into it, beside the packages of the
standard library. `go.mod` has 5 direct dependencies, each with its reason under
[`docs/dependencies/`](../dependencies/):

| Module | What it is for |
| --- | --- |
| `go.etcd.io/bbolt` | the store of the audit log and of the jobs |
| `golang.org/x/crypto` | reading OCSP answers and ASN.1 |
| `github.com/beevik/etree`, `github.com/russellhaering/goxmldsig` | NVIDIA's reference manifests, which are signed XML |
| `github.com/stretchr/testify` | tests only: in no program, and in no program's SBOM |

Three more come with them: `golang.org/x/sys`, `github.com/jonboulle/clockwork` and
testify's `go.yaml.in/yaml/v3`, which no program has either. An SBOM can be read into
a tool that watches for new vulnerabilities (Snyk, Veracode, Phylum) without scanning
the binary again.

## What every change is scanned for

| Check | Tool | What it catches |
| --- | --- | --- |
| `govulncheck` | golang.org/x/vuln | known CVEs in code that can be reached |
| `osv-scanner` | google/osv-scanner | known CVEs in every list of packages in the tree: the Go modules, the worker's Python runtime, the build's tools, what the kits install |
| `gitleaks` | gitleaks/gitleaks | secrets in the code, over the whole history |
| `golangci-lint` | golangci/golangci-lint v2 | errcheck, govet, ineffassign, staticcheck, unused (`.golangci.yml`) |
| `dep-allowlist` | `scripts/check_dep_allowlist.sh` | a direct dependency that is not on the approved list |
| `dep-depth` | `scripts/check_dep_depth.sh` | a chain of dependencies longer than 3 |
| `codeql-go` | CodeQL, `security-and-quality` | weaknesses in the Go code; an alert lands in the repository's Security tab |
| `semgrep-go` | Semgrep: its registry's rules for Go, secrets, Dockerfiles and workflows, and our own (`scripts/semgrep/rules.yml`) | the same by patterns; what our own rules find stops the change |

A pull request that fails one cannot be merged
([CI and security policy](../doctrine/ci-security-policy.md)).

## Questions buyers ask

**How do I know that nothing was added in the release pipeline?** Rebuild the binary
on your own machines and compare the SHA-256. If the two differ, our pipeline is
compromised: please report it as [`SECURITY.md`](../../SECURITY.md) says.

**How often is the SBOM made anew?** With every release. Nothing changes a released
binary in between, so watching for new CVEs against its SBOM is the buyer's.

**Who holds the signing key?** Nobody. Fulcio issues a certificate for one run of the
workflow; the private key stays in that runner's memory and ends with it. There is no
key to steal.

**Has it been audited?** Not by anyone outside the project
([Known limits](../../KNOWN_ISSUES.md#maturity)). An audit would start from the
[controls](../compliance/controls.md), each with the code that holds it, what proves
it and what is left to the deployer, and from the project's own reviews of
[October](https://github.com/vault-genome/evidence/blob/main/reviews/2026-10.md) and
[December 2026](https://github.com/vault-genome/evidence/blob/main/reviews/2026-12.md).

## Related pages

- [ADR 0001](../adr/0001-frozen-producer-verifier-sealer-interface.md): attestation
  by the TEE.
- [ADR 0004](../adr/0004-doctrine-invariants-as-tests.md): the invariants CI holds.
- [`SECURITY.md`](../../SECURITY.md): reporting a vulnerability.
- [Disaster recovery](../operator/runbooks/disaster_recovery.md): what to do after a
  compromise.
