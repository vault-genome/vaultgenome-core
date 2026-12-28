# Supply chain security — buyer-facing summary

| Last updated | 2026-12-28 |
|--------------|------------|
| Owner        | The maintainers (`MAINTAINERS.md`) |
| Audience     | Enterprise buyers' GRC / supply-chain teams, regulators |

This document describes the controls Vault Genome implements to give
buyers a short, verifiable answer to "did the binary you handed us
come from the source code you say it did, and has nothing been
tampered with along the way?"

The answer is "yes" and is independently verifiable using only public
infrastructure (Sigstore's Fulcio and its Rekor transparency log, and the
provenance of the SLSA generator): to verify what was released nobody has
to trust our infrastructure or a signing key of ours. What is released is
cut from a tag that a maintainer signed with a key pinned in this tree.

## What ships with every release

For each binary — the five for Linux x86-64 (`sagvd`, `acp-compute`,
`acpctl`, `acp-bootstrap`, `acp-keygen`), their `-fips` variants, and the
tools for the other platforms the Makefile names (`make -s
cross-binaries`: `acpctl` and `acp-keygen` for `linux-arm64`,
`darwin-amd64`, `darwin-arm64`, `windows-amd64` and `windows-arm64`, and
from 0.15.0 `vgconsole` for those and `linux-amd64`;
`<tool>-<os>-<arch>`, `.exe` on Windows):

| Asset                         | Format       | Source           | Verification path |
|-------------------------------|--------------|------------------|--------------------|
| `<binary>`                    | ELF, Mach-O or PE, static (`CGO_ENABLED=0`) | reproducible Go build | rebuild from source |
| `<binary>.sig`                | Sigstore sig | cosign keyless | `cosign verify-blob` |
| `<binary>.cert`               | x509 cert    | sigstore Fulcio | embedded in `verify-blob` |
| `<binary>.sbom.spdx.json`     | SPDX 2.3 JSON| syft DIR scan   | parse + cross-check go.mod |
| `<binary>.sbom.sig`           | Sigstore sig | cosign keyless | same as `.sig` |
| `<binary>.sigstore.json`, `<binary>.sbom.sigstore.json` (from 0.4.3) | Sigstore bundle (v0.3): the signature, the certificate and the Rekor entry in one file | cosign keyless (`--new-bundle-format --bundle`) | `cosign verify-blob --new-bundle-format --bundle`, with `--trusted-root` and no route |
| SLSA provenance (`*.intoto.jsonl`) | in-toto v1.0 | slsa-github-generator | SLSA verifier CLI |
| `checksums-<tag>.txt`, with its `.sig`, `.cert` and `.sigstore.json` (from 0.12.0) | `sha256sum` format: every binary and the worker package | the release build | `sha256sum -c` over the downloaded assets; `cosign verify-blob` on the list; in the provenance |

From 0.6.1 the two container images ship with it:
`ghcr.io/vault-genome/sagvd` (distroless static) and
`ghcr.io/vault-genome/acp-compute` (python-slim with the worker's
hash-locked runtime), built in `release.yml` from the release's own
signed binaries — the image build compiles nothing, and the binary inside
is byte-identical to the release asset — pushed and signed by digest
(`cosign sign`, keyless), each with an SPDX SBOM attested to the image
and a SLSA provenance of its own from the container generator.
`images-<tag>.txt` among the assets names each image by digest (four
from 0.8.0, the `-fips` images beside), with its Sigstore bundle; a deployment pulls by that digest, never by tag.
Verification: `cosign verify <image>@<digest>` under the release
workflow's identity, `cosign verify-attestation --type spdxjson`, and
`slsa-verifier verify-image` (`docs/operator/05_release_procedure.md` §5).

From 0.8.0 the release also carries a `-fips` variant of every binary
(`sagvd-fips`, `acp-compute-fips`, `acpctl-fips`, `acp-bootstrap-fips`,
`acp-keygen-fips`) and of both images (`ghcr.io/vault-genome/sagvd-fips`,
`ghcr.io/vault-genome/acp-compute-fips`), built on the certified Go
Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`; ADR 0030) from the same
commit by the same reproducible build, with the same signatures, SBOMs
and provenance. A `-fips` image carries its binary at the same path as
the default one.

From 0.12.0 the release also carries `acpctl` and `acp-keygen` for the
five other platforms — the two tools a person runs on their own machine,
built by the same reproducible flags, each with its signature,
certificate, bundle and SBOM, in the provenance and in
`verify-reproducible` — the Python distribution of `pyproject.toml`
(`vaultgenome-<version>-py3-none-any.whl` and `vaultgenome-<version>.tar.gz`,
built twice from the hash-pinned tools of `python/requirements-build.lock`
and compared, the sdist repacked like the worker package so that its bytes
reproduce; signed, SBOMed and in the provenance like a binary) and the
signed checksums list: 188 build assets and four images, 197 assets in all
(97 before 0.12.0, 55 before 0.8.0). From 0.15.0 the console, `vgconsole`,
is among those tools, for the same five platforms and Linux x86-64: 236
build assets, 245 in all. The daemons stay Linux x86-64: they attest with
hardware the other platforms do not have.

From 0.16.0 the console comes as an application too: a disk image for
macOS, an installer for Windows, a package for Debian and Ubuntu on each
of two processors, each with its signature, certificate, bundle and SBOM
and in the provenance: 268 build assets, 277 in all. Each is made on a
machine of its system (`.github/workflows/apps.yml`). The `vgconsole`
packed into it is byte for byte the one the release carries by itself:
the release job holds each to the other, and fails where they differ.
The application around it is not reproducible: a disk image and an
installer carry the time they were made.

PyPI serves those same two files: the `pypi` job publishes them, on a
final tag, under the release workflow's own identity — trusted
publishing, PyPI's trust in the OIDC token of this repository, this
workflow file and the `pypi` environment; no token is stored — after
verifying each under that identity, and PyPI keeps its attestations
beside them. `pip download` of a version gives files whose SHA-256 are
lines of the release's `checksums-<tag>.txt`.

All artifacts are attached to the GitHub Release for the corresponding
signed semver tag (`v*.*.*`). Each release tag is itself git-signed by
a maintainer's key, one of those in
[`.github/allowed_signers`](../../.github/allowed_signers).

## SLSA Build Level

| Level | Required attribute              | Vault Genome status (2026-12) |
|-------|---------------------------------|--------------------------------|
| L1    | Documented build process        | ✅ — `Makefile` + release.yml |
| L2    | Hosted build platform           | ✅ — GitHub Actions runner |
| L2    | Provenance authenticated        | ✅ — slsa-github-generator emits in-toto attestation |
| L3    | Hardened build platform         | ✅ — GHA reusable workflow with isolated environment |
| L3    | Reproducible / non-falsifiable  | ✅ — verified by `make verify-reproducible` (CI sub-check 18) |
| L3    | Provenance non-falsifiable      | ✅ — generator runs in a separate GHA job that has no access to our repo's secrets |
| L4    | Hermetic builds                 | ⏳ not yet — go.mod resolves online (no vendoring); the build is reproducible, not hermetic |
| L4    | Two-party review                | ✅ — `main` takes a change only with the approving review of a code owner, given anew after every push; each of the 134 changes merged from 2026-10-16 to 2026-12-26 had that of a code owner other than its author, on the commit that was merged |

The combination of "byte-reproducible builds" + "build provenance
generated by a separate hardened workflow" + "provenance signed via
sigstore keyless" is the load-bearing trio for SLSA L3.

## Reproducibility — what it means in practice

Two builds from the same git commit on the same Go toolchain version
produce **byte-identical** binaries. This is enforced in CI by
`make verify-reproducible` which:

1. Builds every binary with `-trimpath` + `-buildid=` + `-s -w` flags.
2. Saves the resulting bytes.
3. Wipes the `bin/` directory.
4. Builds every binary again.
5. Diffs the bytes; any difference fails the build.

This means a buyer's auditor can:

```bash
git checkout v1.2.3
docker run --rm -v "$PWD":/src -w /src golang:1.27.5 \
  make build
sha256sum bin/sagvd
```

…and compare the SHA-256 against the one in the released
`provenance.intoto.jsonl`. Match = the binary the buyer received was
produced by the source code we published. No third-party trust needed.

## Cosign keyless verification — exact commands

Verifying a downloaded binary requires only the `cosign` CLI and a
network connection to the sigstore Rekor transparency log. No Vault
Genome key material needs to be trusted:

```bash
# 1. Download the binary, signature, and certificate
curl -L -O https://github.com/vault-genome/vaultgenome-core/releases/download/v1.2.3/sagvd
curl -L -O https://github.com/vault-genome/vaultgenome-core/releases/download/v1.2.3/sagvd.sig
curl -L -O https://github.com/vault-genome/vaultgenome-core/releases/download/v1.2.3/sagvd.cert

# 2. Verify signature + transparency-log entry
cosign verify-blob \
  --signature sagvd.sig \
  --certificate sagvd.cert \
  --certificate-identity-regexp 'https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  sagvd
```

A successful exit means:

- The binary was signed by a Fulcio-issued certificate during a GitHub
  Actions run on the `release.yml` workflow at the named tag (i.e.,
  not on a fork, not on a PR, not on `main`).
- The signature is logged in Rekor — the operation is publicly
  auditable; an attacker who later compromised our keys (none exist;
  cosign keyless uses ephemeral certs) could not retroactively forge
  history.
- Anyone who downloaded the same release can independently confirm
  byte equivalence.

With the bundle (from 0.4.3), one file carries all three — and a host
with no route at all still verifies, given the Sigstore trust root as a
file:

```bash
# on a connected machine, once: the trust root, through TUF, into cosign's cache
cosign initialize
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
# on the host, no route needed
curl -L -O https://github.com/vault-genome/vaultgenome-core/releases/download/v1.2.3/sagvd.sigstore.json
cosign verify-blob --new-bundle-format \
  --bundle sagvd.sigstore.json --trusted-root trusted_root.json \
  --certificate-identity-regexp 'https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  sagvd
```

`--trusted-root` gives cosign Fulcio's, Rekor's and the CT logs' keys
from the file; the certificate chain, the signed certificate timestamp
and the Rekor entry's inclusion proof are checked from the bundle, and
nothing is fetched. `--offline` is not that: on cosign 2.6.5 it still
updates TUF from the mirror and fails without a route (measured; cosign 3
deprecates the flag with the same advice). The rehearsal `v0.4.3-rc2`
verified all twelve bundles with the network denied, and on an
air-gapped host with egress denied (`scripts/hardware-test/air-gap/`).

## SBOM — what's in a binary

`syft` produces an SPDX-2.3-format SBOM listing every Go module
included in the binary: of the modules below those that are linked into
that program, beside the standard library's packages. `go.mod` has

- 5 direct dependencies (`go.mod`), every one with a justification under
  [`docs/dependencies/`](../dependencies/):
  - `go.etcd.io/bbolt` (the audit log's store)
  - `golang.org/x/crypto`
  - `github.com/beevik/etree` and `github.com/russellhaering/goxmldsig`
    (NVIDIA's reference manifests, signed XML)
  - `github.com/stretchr/testify` (tests only: it is in no program, and in
    no SBOM of one)
- three indirect ones: `golang.org/x/sys`, `github.com/jonboulle/clockwork`
  and testify's own `go.yaml.in/yaml/v3`, which no program has either.

The SBOM is signed alongside the binary; integrity is end-to-end.
Buyers can ingest the SBOM into their SCA tooling (Snyk, Veracode,
Phylum) for ongoing vulnerability monitoring without re-scanning the
binary.

## Vulnerability scanning at build time

Every `vault-gate` CI run executes:

| Check          | Tool                  | What it catches |
|----------------|-----------------------|------------------|
| `govulncheck`  | golang.org/x/vuln     | Known CVEs against actually-reachable code paths |
| `osv-scanner`  | google/osv-scanner    | Known CVEs against every list of packages in the tree: the Go modules, the worker's Python runtime, the build's tools, what the kits install (broader, less false-positive-suppressed) |
| `gitleaks`     | gitleaks/gitleaks | Hard-coded secrets, over the whole history |
| `golangci-lint`| golangci/golangci-lint v2 | errcheck, govet, ineffassign, staticcheck, unused (`.golangci.yml`) |
| `dep-allowlist`| `scripts/check_dep_allowlist.sh` | Direct deps off the approved list |
| `dep-depth`    | `scripts/check_dep_depth.sh` | Transitive chain length > 3 hops |

A PR that breaks any sub-check cannot merge; the merge gate is
documented in [`docs/doctrine/ci-security-policy.md`](../doctrine/ci-security-policy.md).

## Buyer evaluation FAQ

**Q: Can you produce evidence the binary I'm running was built from
the source you publish?**
A: Yes. `cosign verify-blob` against the binary, sig, and cert from
the release — or against the binary and its Sigstore bundle, offline.
The cert chains to GitHub Actions via Fulcio, the
signature is logged in Rekor, and the build provenance attestation
identifies the exact git commit + workflow run. SLSA L3 today; L4
moves to a hermetic builder when funded.

**Q: How do I know nothing was added in the release pipeline that
wasn't in the source?**
A: Reproducible build flag set means you can rebuild the binary from
source on your own infrastructure and confirm byte equivalence (SHA-256
match against the released artifact). If they differ, our CI is
compromised — please report it as [`SECURITY.md`](../../SECURITY.md)
says.

**Q: What's your SBOM update cadence?**
A: SBOMs are regenerated on every release tag. Between releases the
production binary's SBOM is the same as the release one — there is no
hot-patching path that could insert new dependencies. CVE monitoring
between releases is the buyer's responsibility against the SBOM
already shipped.

**Q: Have you been audited?**
A: No formal audit has been engaged. What an audit would start from is
in the tree: each control with the code that holds it, the test or the
record that proves it and what is left to the deployer
([`docs/compliance/controls.md`](../compliance/controls.md)), the maps
from a bank's requirements to them beside it, and the security reviews
in this directory.

**Q: Who owns the signing key?**
A: No one. Cosign keyless uses ephemeral certificates issued by
Fulcio for the duration of a single CI run; the private key never
leaves the GitHub Actions runner's memory and is not persistable.
This intentionally rules out the "compromise the signing key, sign a
malicious binary" attack class — there is no key to compromise.

## Out of scope here, in scope elsewhere

- TEE-side cryptographic attestation: see
  [`docs/adr/0001-frozen-producer-verifier-sealer-interface.md`](../adr/0001-frozen-producer-verifier-sealer-interface.md).
- Compliance framework mapping: see
  [`docs/compliance/controls.md`](../compliance/controls.md).
- Doctrinal architectural invariants enforced by CI: see
  [`docs/adr/0004-doctrine-invariants-as-tests.md`](../adr/0004-doctrine-invariants-as-tests.md).
- Reporting a vulnerability, and what to expect after it: see
  [`SECURITY.md`](../../SECURITY.md).
- What to do after a compromise: see
  [`docs/operator/runbooks/disaster_recovery.md`](../operator/runbooks/disaster_recovery.md).
