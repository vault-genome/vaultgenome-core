<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# CI and supply-chain security policy

What a change has to pass before it is merged, what a dependency has to pass
before it is taken, and what a release carries. Scripts, workflows and tests
cite the sections by number.

## 1. The gate

`.github/workflows/vault-gate.yml` runs on every pull request to `main` and every
push to it. It has 22 checks: 19 with a number and three with a letter (05b, 14a,
14b). A change is merged only when all are green.

| Check | What it holds | `make` target |
|---|---|---|
| 01 fmt | the code is formatted | `fmt-check` |
| 02 vet | Go's vet finds nothing | `vet` |
| 03 build | every program builds, also on the certified cryptographic module, and the tools a release ships build for each platform they are shipped for | `build`, `build-fips`, `build-cross` |
| 04 unit | the unit tests | `test` |
| 05 race | the same under the race detector | `test-race` |
| 05b fips140 | the same under `fips140=only`: an algorithm that is not approved fails instead of running ([ADR 0030](../adr/0030-the-fips-140-3-build.md)) | `test-fips140-only` |
| 06 integration | the built programs, run as processes that speak to each other | `test-integration` |
| 07 coverage | §8 | `coverage-thresholds` |
| 08 lint | golangci-lint, with `.golangci.yml` | `lint` |
| 09 terminology | §4 | `terminology` |
| 10 govulncheck | §5 | `vuln` |
| 11 osv-scanner | §5 | in CI only |
| 12 gitleaks | §10 | `secrets` |
| 13 sbom | an SBOM of the tree is made | `sbom` |
| 14 license-headers | §7 | `license-headers` |
| 14a dco | every commit under review has the sign-off of its author ([CONTRIBUTING.md](../../CONTRIBUTING.md)) | `dco` |
| 14b deploy-templates | the templates of the deploy buttons hold the guest script that stands beside them | `deploy-templates` |
| 15 doctrine-tests | the invariants ([ADR 0004](../adr/0004-doctrine-invariants-as-tests.md)) | `test-doctrine` |
| 16 dep-allowlist | §3.1 | `dep-allowlist` |
| 17 dep-depth | §3.2 | `dep-depth` |
| 18 verify-reproducible | §9 | `verify-reproducible` |
| 19 applications | the console's application for each system is made, installed as a person installs it, opened, watched from outside and taken off (ADR 0046, decision 7). The window for Ubuntu and for Windows, which is C and C++, is made and tried once more with the compiler's checkers of memory in it | on a machine of its system (`deploy/console`) |

`make vault-gate` runs 17 of them on your machine: all but 06, 11, 13, 18 and 19.

The checks run in parallel jobs: one for what reads the tree and builds it, one for
each way the tests run (04 to 07), and one for the application of each system
(`.github/workflows/apps.yml`, which a release runs too). The job named
`vault-gate`, the status check `main` requires, joins them. It runs whatever the
others came to and is green only when each of them is, so a job that fails or
never runs is no green gate.

## 2. Toolchain

Every workflow pins the Go toolchain to an exact patch version (`go-version:` in
the `actions/setup-go` step, or `go-version-file: go.mod`, whose `go` directive names
a patch version too). It never floats: a bump is a reviewed change. When
govulncheck reports an advisory against the standard library (§5), the pin moves
to the first patch release that fixes it. The `go` directive of `go.mod` is the
least version the source needs, and the two may differ.

## 3. Dependencies

The product takes few dependencies, and two checks keep it so.

### 3.1 Direct-dependency allowlist

Every direct module dependency stands on `scripts/dep_allowlist.txt`
(`scripts/check_dep_allowlist.sh`). The script reads which ones are direct from
`go mod edit -json` (`Indirect == false`). A new entry needs §3.3. Indirect
dependencies are not on the list; §3.2 governs them.

### 3.2 Transitive depth cap

The longest path in the module graph has at most **3** edges
(`scripts/check_dep_depth.sh`). A dependency that brings a deeper chain fails the
gate. It is replaced, or excepted by name in `scripts/dep_depth_exceptions.txt`,
which the script reads. There is no exception today.

### 3.3 Justification records

Each direct dependency has a page at `docs/dependencies/<module>.md`: why it is
needed, what it is trusted to do, and what comes with it. The pull request that
brings it in carries the approval of both founders.

### 3.4 Base images

Every Dockerfile names each of its bases by tag and by digest, and the user its
image runs as. Once a week Dependabot asks for what the tag names then. Two
versions are not the bot's to raise: Go's moves with the toolchain (§2), and the
worker's Python stays the one its measurements were made on. The `images` workflow
builds all five images and uses them before such a change is merged.
`test/doctrine/images_test.go` holds the Dockerfiles, the folders Dependabot looks
into and that workflow to this.

## 4. Terminology

`scripts/terminology_check.sh` fails where a name of
[Terminology](terminology.md) §4 stands in the tree. §5 of that page is advice,
and no check reads it.

## 5. Vulnerability scanning

Two scanners run on every change:

- **govulncheck** follows the calls. It fails on an advisory the code can reach,
  in a dependency or in the standard library. It reads the root module and the two
  helper modules (`tools/oracle` and the AWS Nitro kit's `vsock-attest`). An
  advisory against the standard library is met by the bump of §2.
- **osv-scanner** goes by presence. It fails on a version with a known advisory,
  reached or not. It is given every list of packages in the tree by name: the
  three modules, the worker's Python runtime, the tools the Python distribution is
  built with, and what the kits install on their machines. A list it is not given
  fails `test/doctrine/package_lists_test.go`.

An advisory may be ignored in the open only: by its id, in the `osv-scanner.toml`
beside the list, with the reason and a last day, after which the gate asks again.
Two kinds qualify:

- one that no release of the dependency fixes, for a package the module does not
  import;
- one of a part of a package that nothing here starts, in a version that recorded
  measurements stand on, until they are made on a newer one.

## 6. Supply-chain attestation

`.github/workflows/release.yml` builds a release from a `v*.*.*` tag. First it
verifies the tag's signature against the maintainers' keys pinned on the default
branch (`.github/allowed_signers`, `.github/release-signing-keys.asc`), never
against keys in the tagged tree. A tag that does not verify makes no release.
Every artifact of a release, from the programs and their `-fips` variants to the
console's applications, carries three attestations:

- an **SBOM** in SPDX-JSON, made by **syft**;
- a **cosign** keyless signature (`sign-blob`) with an entry in the transparency
  log;
- **SLSA** provenance from the generator of `slsa-framework`.

`test/doctrine/` holds the workflow to all three. What a release carries and how to
check it is in [Supply chain](../security/supply_chain.md).

## 7. License headers

Every Go, Python and shell file has, within its first ten lines, the copyright
statement of `NOTICE` (`Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin`)
and `SPDX-License-Identifier: AGPL-3.0-or-later`
(`scripts/license_header_check.sh`). In three directories the check requires
`SPDX-License-Identifier: Apache-2.0` instead: `pkg/teeconformance` (the public
conformance package), `tools/corpus-harness` and `test/corpus/sev-snp` (the
conformance corpus and its harness)
([ADR 0003](../adr/0003-agpl-commercial-dual-licensing.md)).

## 8. Coverage thresholds

`scripts/coverage_check.sh` holds every product package (`internal/`, `cmd/`,
`pkg/`) to a share of statements that the tests run:

| Class | At least |
|---|---|
| `internal/contracts/...` (wire contracts) | 90% |
| `internal/validation/operational/...` | 90% |
| `internal/vault/orchestration/...` | 90% |
| every other product package | 80% |
| all of them together | 90% |

A threshold is a floor and not a target: it stops a change that silently takes
code out of what is tested. The doctrine tests beside it hold behavior.

`make coverage` runs the whole suite with `-coverpkg=./...`. A statement counts as
covered when any test of the module runs it, and is counted once however many test
binaries report it. Packages are weighted by statements.

A package below its share needs a line in `scripts/coverage_floors.txt` with the
floor it may not drop below. A floor is only ever raised, and the line goes when
the package meets its share. Every package meets it today: the file holds the floor
of the total alone. The gate prints the full table on every run.

Branch coverage of the wire contracts (`internal/contracts/...`) is measured by
gobco (v1.3.4, installed at a commit) in `.github/workflows/branch-coverage.yml`
(`make branch-coverage`, `scripts/branch_coverage.sh`): each condition is counted
on both sides. The report goes to the job's summary and to an artifact. It is a
reading, and no threshold is enforced.

## 9. Reproducible builds

`make verify-reproducible` builds every program twice from a clean `bin/` with
the same flags (`-trimpath`, an empty `-buildid`, pinned `-ldflags`) and fails
where two outputs differ in one byte. A time stamp, a path of the build machine or
a random build ID does not reach a release.

## 10. Secret scanning

In the gate `gitleaks` reads the whole history; `make secrets` reads the files as they
are. What only has the shape of a
secret stands in `.gitleaks.toml`, by its path or its text, with the reason:
attestation evidence with its public certificate chains, test vectors of others, and
keys made for a test and used for nothing else. Anything else that looks like a
secret is treated as an incident.
