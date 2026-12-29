# OpenSSF Best Practices badge: where each criterion is met

The project holds the
[OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/15491) at its silver
level. The badge is a self-certification against published criteria: a maintainer answers,
and anyone can review the answers. This page takes the criteria of the first level,
passing, and says for each where in the tree it is met, so that an answer can be checked.
The names are those of the badge's `criteria.md`. Every MUST is met, every SHOULD is met,
and every SUGGESTED is answered.

## Basics

| Criterion | Status | Where |
| - | - | - |
| description_good | Met | `README.md`, its first paragraphs: what the software does and for what |
| interact | Met | `README.md`: how to try, deploy and download it; `SUPPORT.md`: where to ask and report; `CONTRIBUTING.md`: how to change it |
| contribution | Met | `CONTRIBUTING.md`: pull requests, branches, commits, and the checks |
| contribution_requirements (SHOULD) | Met | `CONTRIBUTING.md`: terminology, doctrine tests, Conventional Commits, signed commits with a sign-off, a checklist |
| floss_license | Met | AGPL-3.0-or-later, `LICENSE`; the conformance corpus and its tools are Apache-2.0 |
| floss_license_osi (SUGGESTED) | Met | both licenses are approved by the OSI |
| license_location | Met | `LICENSE` at the root; an SPDX line in every Go, Python and shell file (`make license-headers`) |
| documentation_basics | Met | `README.md` and the operator's guide, `docs/operator/00_overview.md` to `11_fleet.md` |
| documentation_interface | Met | `docs/reference/cli.md`: every command and flag, generated from the programs; `docs/reference/api.md`: the REST API; `docs/spec/`: the protocol's draft |
| sites_https | Met | github.com and vaultgenome.com, both over HTTPS |
| discussion | Met | GitHub issues, discussions and pull requests: searchable, readable without an account |
| english (SHOULD) | Met | documentation and comments are in English |
| maintained | Met | `CHANGELOG.md`: a release every few weeks, and what is in work under Unreleased |

## Change control

| Criterion | Status | Where |
| - | - | - |
| repo_public, repo_track, repo_interim | Met | a public git repository; every change is a signed commit that reaches `main` through a pull request |
| repo_distributed (SUGGESTED) | Met | git |
| version_unique, version_semver (SUGGESTED), version_tags (SUGGESTED) | Met | Semantic Versioning; each release is a signed tag, `vX.Y.Z` |
| release_notes | Met | `CHANGELOG.md`, in the form of Keep a Changelog, linked from every release on GitHub |
| release_notes_vulns | Met | the *Security* section of a release in `CHANGELOG.md` names the advisories it fixes |

## Reporting

| Criterion | Status | Where |
| - | - | - |
| report_process, report_tracker (SHOULD), report_archive | Met | GitHub issues, public and searchable; `SECURITY.md` for a vulnerability |
| report_responses, enhancement_responses (SHOULD) | Met | the closed issues, each acknowledged and resolved in public |
| vulnerability_report_process | Met | `SECURITY.md`: a private advisory on GitHub, or `security@vaultgenome.com` for a reporter without an account there |
| vulnerability_report_private | Met | `SECURITY.md`: only the maintainers see a private advisory; a report by mail leaves its details for a private channel |
| vulnerability_report_response | Met | `SECURITY.md` promises an acknowledgement within 72 hours and a first assessment within 7 days |

## Quality

| Criterion | Status | Where |
| - | - | - |
| build, build_common_tools (SUGGESTED), build_floss_tools (SHOULD) | Met | `make build`: every program, with the Go toolchain alone, reproducibly (`make verify-reproducible`). The console's window is compiled by its system's own compiler (`deploy/console/`) |
| test, test_invocation (SHOULD) | Met | `make test`, which runs `go test ./...`; `python -m pytest` for the worker |
| test_most (SUGGESTED) | Met | the gate holds each package to a floor of coverage (`make coverage-thresholds`); mutation testing, once a week, to a second one (`.github/workflows/mutation.yml`, `scripts/mutation_floors.txt`) |
| test_continuous_integration (SUGGESTED) | Met | `.github/workflows/vault-gate.yml`, on every pull request and every push to `main` |
| test_policy, tests_are_added, tests_documented_added (SUGGESTED) | Met | `CONTRIBUTING.md`: the checklist asks for tests of new behavior, the review for a test that failed before the fix |
| warnings, warnings_fixed, warnings_strict (SUGGESTED) | Met | `go vet` and `golangci-lint` (`.golangci.yml`) in the gate, which fails on any finding; the console's window is compiled with warnings as errors |

## Security

| Criterion | Status | Where |
| - | - | - |
| know_secure_design, know_common_errors | Met | the [threat model](../security/threat_model.md), the [assurance case](../security/assurance_case.md), the decisions in `docs/adr/`, and the maintainers' own work on standards of attestation |
| crypto_published, crypto_floss | Met | ECDSA over P-256 and P-384, Ed25519, X25519, AES-256-GCM, SHA-256, SHA-384 and SHA-512, HKDF, ML-KEM and ML-DSA (FIPS 203, 204), and RSA for what chip makers and clouds sign with it, all from Go's standard library; `golang.org/x/crypto/ocsp` reads OCSP answers. A key is shared among custodians by Shamir's scheme with Pedersen's commitments, both published (ADR 0042). [Where each is used](banking.md#6-the-cryptography-in-use-against-the-registries-banks-cite) |
| crypto_call (SHOULD) | Met | the primitives are called, not written here. Written here are the reading of formats (CBOR and COSE, CMS, the GPU's SPDM report) and the arithmetic of a key's shares over the library's P-384 (`internal/genome/keyshare/`), which no library offers: it is held to the vectors of RFC 9380 and RFC 9591 and to a second reader in Python (`tools/keyshare/reader.py`) |
| crypto_keylength, crypto_working, crypto_weaknesses (SHOULD) | Met | P-256 and P-384, Ed25519, X25519, AES-256-GCM, SHA-256, and RSA of 2048 bits or more where a chip maker or a cloud signs with it |
| crypto_pfs (SHOULD) | Met | TLS 1.3 on every connection between the daemons and with a person's console, its key agreed anew each time by the hybrid of ML-KEM-768 and X25519. The operator's REST API has no TLS of its own and stays on the loopback or behind the deployer's |
| crypto_password_storage | N/A | no password is stored: daemons have certificates, programs a bearer token, people at the console a key |
| crypto_random | Met | `crypto/rand` for every key and nonce |
| delivery_mitm, delivery_unsigned | Met | downloads over HTTPS; releases signed with cosign, keyless, with provenance of SLSA Build Level 3. `README.md` has the commands that check a download |
| vulnerabilities_fixed_60_days, vulnerabilities_critical_fixed (SHOULD) | Met | `govulncheck` and OSV-Scanner in the gate, over every list of packages in the tree. An advisory is set aside by its id alone, with a reason and a last day, in the `osv-scanner.toml` beside its list; one is ([Models](../../KNOWN_ISSUES.md#models)) |
| no_leaked_credentials | Met | `gitleaks` over the whole history in the gate (`.gitleaks.toml`) |

## Analysis

| Criterion | Status | Where |
| - | - | - |
| static_analysis, static_analysis_common_vulnerabilities (SUGGESTED), static_analysis_often (SUGGESTED) | Met | on every pull request, CodeQL reads the Go code with `security-and-quality`, and Semgrep reads the tree (`.github/workflows/codeql.yml`, `semgrep.yml`) |
| static_analysis_fixed | Met | an alert of CodeQL lands in the repository's Security tab and is fixed before the next release. What our own Semgrep rules find stops a change; what the registry's rules find is triaged there |
| dynamic_analysis, dynamic_analysis_enable_assertions (SUGGESTED) | Met | 21 fuzz targets (`Fuzz*`) on what is parsed here run with their seeds in the gate, and `make fuzz` runs each for twenty seconds; the race detector runs in the gate too (`make test-race`) |
| dynamic_analysis_unsafe (SUGGESTED) | Met | the daemons and the command-line programs are Go, with no C linked in. The console's window is C on Linux and C++ on Windows (`deploy/console/linux/main.c`, `deploy/console/windows/main.cpp`); it shows the page of `vgconsole`, and verifies and decides nothing. On every change it is made once more with AddressSanitizer in it, on Ubuntu with traps for undefined behavior too, and that application is installed, opened and worked by the tests of `deploy/console/` like the others; what a checker finds fails the gate |
| dynamic_analysis_fixed | Met | what fuzzing or the race detector finds fails the gate and is fixed before the change is merged |
