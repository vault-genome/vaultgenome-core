# Assurance case

Why the security requirements of this software are met, with the argument
laid out so it can be checked: the requirements, the threat model and
trust boundaries, the design principles and where each is applied, the
common implementation weaknesses and what counters each, and what is left
over. Every claim here points at a file in the tree, a test that fails
when the claim stops being true, or a record under
[`VERIFIABLE-CLAIMS.md`](../../VERIFIABLE-CLAIMS.md). Where the argument
is weak, it says so.

## 1. Security requirements — what a user can and cannot expect

The product is the authority daemon `sagvd`, which is also each custodian
of a genome's key; the in-TEE worker `acp-compute`; `acp-bootstrap`, which
is the standby and each server of a fleet; the operator's CLI `acpctl`; the
person's console `vgconsole`; and the Python worker under `workers/genome`.
A user can expect:

1. **A sealed genome is confidential and its integrity is checked on open.**
   Genome v3: AES-256-GCM segments under a fresh key that is not in the
   file; a single flipped byte is refused with an authentication failure
   ([C2](../../VERIFIABLE-CLAIMS.md#c2), the tamper step of every kit).
2. **A genome's key is released only to an attested, allow-listed
   destination.** The authority verifies the destination TEE's evidence
   against the operator's policy before any key moves, and records the
   decision first ([C8](../../VERIFIABLE-CLAIMS.md#c8),
   [C14](../../VERIFIABLE-CLAIMS.md#c14), ADR 0011). Under a policy that
   names custodians no machine holds the key outside the one that uses it:
   each custodian holds a share, and more than half of them must each decide
   ([C63](../../VERIFIABLE-CLAIMS.md#c63), ADR 0042).
3. **What was restored is what was sealed, and the verdict is signed.** The
   equivalence gate's EXACT / EQUIVALENT / FAIL verdict is a signed object
   over sealed reference fixtures ([C16](../../VERIFIABLE-CLAIMS.md#c16),
   [C19](../../VERIFIABLE-CLAIMS.md#c19), ADR 0008).
4. **Every decision is on an append-only, hash-chained record** that a
   third party can verify after the fact
   ([`04_observability.md`](../operator/04_observability.md)).
5. **The binaries are what the source says.** Reproducible builds,
   keyless signatures and SLSA Build Level 3 provenance on every release
   ([C11](../../VERIFIABLE-CLAIMS.md#c11),
   [`supply_chain.md`](supply_chain.md)).
6. **The operator can stop it with one signature.** While the stop is on
   no key is released, no job is admitted and none goes on, and a stop
   pressed at a console is undone neither by an older list put in its
   place nor by one signed for another server (ADR 0010). Under a policy
   that names a fleet the running model stops too, and a server that no
   longer hears the custodians of its policy stops the model by itself ([C64](../../VERIFIABLE-CLAIMS.md#c64), ADR 0045).
7. **A person can check a machine on their own computer** before they
   believe anything it shows ([C60](../../VERIFIABLE-CLAIMS.md#c60), ADR
   0039).

A user cannot expect: protection against a compromised TEE vendor or an
undisclosed hardware side channel; attestation of SGX inside the product,
or a daemon in a Nitro enclave other than the one that receives a key
([`VERIFIABLE-CLAIMS.md`, "What we do not
claim"](../../VERIFIABLE-CLAIMS.md#what-we-do-not-claim)); resistance to a
quantum adversary beyond what the key agreement of the connections
(ML-KEM-768 beside X25519) and the suites of the chosen profile give (ADR
0029, 0031); a release authority that goes on when so many custodians are
lost at once that those left cannot give a key back; or safety against an
operator who signs a bad policy.
The limits are listed with the claims and in
[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md).

## 2. Threat model and trust boundaries

The threat model is [`threat_model.md`](threat_model.md): STRIDE per
platform and for the control plane, each threat with its mitigation
mapped to a control in [`../compliance/controls.md`](../compliance/controls.md).
The trust boundaries, named once here so the rest of the argument can
refer to them:

| Boundary | What crosses it | What guards it |
| - | - | - |
| B1 Operator ↔ authority (`acpctl`, REST API ↔ `sagvd`) | job submissions, the policy, the stop list | the policy and the stop list are documents under the operator's signature; the REST API stays on the loopback, or asks for a bearer token of at least 32 characters and leaves the network to the deployer, for it has no TLS settings; every job it takes is on the record |
| B2 Authority ↔ worker (`sagvd` ↔ `acp-compute`, the Return Path) | attestation evidence, sealed material, candidate outputs, validation verdicts | mutual TLS 1.3 off the loopback (`MinVersion: tls.VersionTLS13` in every daemon, no `InsecureSkipVerify` in the product); TEE attestation both ways in the handshake; the worker's registry entry pins its measurement; every later frame is bound to that handshake; the candidate and the verdict are signed |
| B3 Worker ↔ hardware (`acp-compute` ↔ `/dev/sev-guest`, vTPM, GPU) | measurements, reports, sealed keys | the platform's own attestation and sealing; the product reads reports, it does not trust the host |
| B4 Authority ↔ its storage (audit log, keystore) | audit events, keys at rest | append-only bbolt with a hash chain; key files that `acpctl seal-keys` seals to the chip or to its vTPM, as `acpctl provision` and the deploy buttons have it done (a plain one is read as well); no key is handed to the logger |
| B5 Source ↔ binary (the build and release) | the code, its dependencies, the toolchain | pinned toolchain and actions, reproducible builds, keyless signing, SLSA provenance, signed tags with pinned signers |
| B6 Custodians ↔ the primary, the standby, a fleet's servers and one another | shares of keys, words, boards, statements, receipts, copies of sealed generations | every document is signed by its sender; one that admits a machine carries the report of its chip too, taken for the asker's own fresh number, or, a custodian's word, for the heartbeat it answers; shares are held to commitments the sentinel signed; TLS 1.3 off the loopback |
| B7 A person ↔ the machines (`vgconsole` ↔ `sagvd`) | the chip's answer, the record, the stop, an order to move | mutual TLS 1.3 against a list of people's own keys; the evidence and the record verified on the person's computer; the roles held by the server; the stop and an order signed with a key no server has |

Assets: session secrets, model weights, the audit chain, attestation
evidence, sealed material, the signing keys of releases. The residual
risks accepted at each boundary are the threat model's "Cross-platform
residual risks" table.

The threat model was reviewed on 2026-10-14 ([`review-2026-10.md`](review-2026-10.md))
and, for B6 and B7, in December 2026 ([`review-2026-12.md`](review-2026-12.md));
the review of 2026-08-06 had not been held, and the October record says so.

## 3. Secure design principles, and where each is applied

| Principle | Where it is applied | What fails if it is dropped |
| - | - | - |
| **Fail-safe defaults** | what is not proven is refused and never repaired: a job whose attestation, session or manifest does not check, whatever the gate said; a key-release token for another measurement, handshake or decision; a failover policy the operator's key did not sign, or with a field the program does not know; a restore receipt that its machine's evidence does not vouch for; an audit log with a link or a signature that does not verify, on which `sagvd` does not start; a configuration or a registry with a name the daemon does not know or one given twice (`internal/shared/safejson`) | the refusal tests: `internal/validation/operational/operational_test.go`, `internal/bootstrap/crosscloud/receiver_test.go`, `internal/vault/failover/policy*_test.go`, `internal/genome/receipt/receipt_test.go`, `internal/audit/chain/persistent_test.go`, `internal/contracts/*/refusals_test.go` |
| **Least privilege** | `sagvd` can issue jobs but cannot run worker code; workers attest into the authority, never the reverse; a custodian holds a share and no key; a person has the role the server gives their key; the token of every workflow reads, and a job that writes names what it writes; containers run as non-root, `sagvd`'s from a distroless image and the worker's from Python's slim one, each pinned by its digest | `test/doctrine/workflow_tokens_test.go`; Scorecard Token-Permissions; the compose files |
| **Complete mediation** | a frame of the Return Path is decoded into the one body its type names, and a candidate is taken after its worker's signature; every key release passes the policy and is recorded before it moves (`FAILOVER_DECIDED` precedes the move) | the transport's refusal tests; doctrine invariants in `test/doctrine/` |
| **Economy of mechanism** | the primitives are the Go standard library's (Ed25519, ECDSA P-256/P-384, ML-DSA-87, X25519, AES-256-GCM, SHA-256/384/512; and, for every key encapsulation across clouds and in escrow, RFC 9180 HPKE from `crypto/hpke` under a named suite — X25519, P-384, ML-KEM-768, the MLKEM1024-P384 hybrid, X-Wing — chosen by a profile on both daemons, ADR 0029, 0031); what is written here is encoding, and one thing no library gives: a key in shares, Shamir's under Pedersen's commitments, over the library's own P-384 (`internal/genome/keyshare`, ADR 0042), with no branch or table on a secret and no secret multiplied by a secret; 5 direct dependencies, each justified under `docs/dependencies/` and depth-limited (`scripts/check_dep_allowlist.sh`, `check_dep_depth.sh`) | the gate's allowlist and depth checks; the suite table against RFC 9180 and draft-ietf-hpke-pq in `internal/vault/kms/suite_test.go`; the shares against RFC 9380's and RFC 9591's vectors, every case of a small field, and a second reader in another language (`internal/genome/keyshare`) |
| **Separation of privilege** | a genome's key is escrowed to the authority at seal time and released only against attestation plus policy; under custodians no one of them can release it, and more than half must each decide by their own clock and their own copy of the record; two maintainers review every governed path (`CODEOWNERS`), a release is cut from a tag that one of them signed with a key pinned in the tree (`.github/allowed_signers`, `GOVERNANCE.md`) | branch protection, `allowed_signers` |
| **Open design** | the design is in the decision records ([`docs/adr/`](../adr/README.md)); the protocols are modelled and the verdicts recorded (`formal/`); what is claimed is in `VERIFIABLE-CLAIMS.md` with the records; anyone rebuilds the binaries byte for byte (`make verify-reproducible`) | the claims register, the reproducible-build check |
| **Defence in depth** | TEE attestation and policy and signed verdicts and the audit chain, each checkable without the others | — |
| **Psychological acceptability** | `acpctl` prints what it refused and why; the preflight page says what to check before relying on a deployment; the console says in plain words what a machine proved and what it did not | `cmd/vgconsole/console_test.go`, which holds its words |

## 4. Common implementation weaknesses, and what counters each

| Weakness class | Counter | Where it is enforced |
| - | - | - |
| Memory safety (overflows, use-after-free) | Go throughout the product; `CGO_ENABLED=0`; no C in the shipped binaries (the C in the tree is an SGX measurement kit, not shipped) | the build; `dynamic_analysis_unsafe` is N/A for the product |
| Untrusted input (parsers, encodings, wire frames) | every contract is validated by an allow-list before it is used, and a frame is bounded before it is read; 22 fuzz targets (`Fuzz*`; `make fuzz` runs them all) on what is parsed here and comes from elsewhere: the evidence of each kind of chip, the frames and the first messages of the Return Path, canonical JSON, the files a person writes; their seeds, genuine evidence among them, run with the tests of every change; the race detector on every test package | `go test` in the gate; `make test-race` |
| Injection (logs, commands, paths) | structured `slog` with typed attributes; a request-supplied identifier reaches a log line only through `logSafe`, which strips carriage returns and newlines so a caller cannot forge a record (the nine `go/log-injection` CodeQL findings of 0.4.0, fixed that way in `cmd/sagvd`, `cmd/acp-compute` and `internal/bootstrap/crosscloud`); a program the product starts — the gate's process, a tripwire's probe, the model's commands, `tpm2-tools` — is started by its argument list, never through a shell | CodeQL `security-and-quality` and Semgrep on every pull request |
| Cryptographic misuse | the standard library's primitives, and the arithmetic of shares over them (§3, economy of mechanism); fresh keys and nonces from `crypto/rand`; AAD-bound sealing; TLS 1.3 only with certificate verification on by default; constant-time comparison (`crypto/subtle`) where secrets are compared | code review on governed paths; the refusal tests |
| Secrets in logs, files or exports | the logger is given identifiers, names and counts, not key material: key ids and tenant ids are logged through their `fmt.Stringer` types (`internal/vault/keys`), seeds and sealing keys are never passed to it — held by code review on the governed paths, not by a `LogValuer` (there is none in the tree; an earlier version of this row said there was); doctrine invariant `TestInvariant_07_NoRawExport` rejects any write sink outside the allow-list; gitleaks over the full history in the gate | `test/doctrine/`; the gate; `CODEOWNERS` review |
| Vulnerable dependencies | govulncheck (reachability) on the Go modules and osv-scanner (presence) on every list of packages in the tree, the worker's Python runtime among them; Dependabot for Go, the actions and the bases of the images; an ignored advisory has its reason and a last day (`osv-scanner.toml` beside its list) | the gate, every pull request |
| Supply chain of the build | toolchain and every action pinned by commit, container images by digest, Python wheels by hash; SBOM, keyless signatures and SLSA provenance on every release; signed tags with the signers pinned in git | `release.yml`; `docs/security/supply_chain.md` |
| Concurrency errors | the race detector on every package in the gate | `make test-race` |
| Insufficient testing | statement coverage held at thresholds per package and 90 % overall by the gate; mutation testing once a week, with a floor for each package; doctrine invariants as tests | `scripts/coverage_check.sh`; `scripts/mutation.sh`; `mutation.yml` |
| Silent drift between documentation and code | the CLI reference is generated from the binaries; every claim cites its record; what this page, the threat model and the control catalogue name — a test, a file, a claim, a decision — is held to the tree; documentation defects are fixed as bugs | `make cli-reference`; `VERIFIABLE-CLAIMS.md`; `test/doctrine/catalogue_test.go` |

## 5. What this argument does not cover

- The TEE vendors' silicon and firmware, and side channels not yet
  public: accepted residual risks, with the compensating controls in the
  threat model's table.
- The Python worker's runtime (torch, transformers): installed by hash
  from locks and scanned, but its own code is outside this argument except
  for how the product loads it (local files only, no remote code).
- A malicious maintainer: two maintainers review governed paths and the
  build is reproducible, which lets a buyer check; it does not prevent a
  colluding pair.
- The hardware kits under `scripts/hardware-test/`: they measure, they are
  not the product, and their scripts are held to a lower bar.

## 6. Maintenance

This case is reviewed with the threat model, and whenever a boundary in
§2 changes (a new TEE backend, a new network listener, a new key release
path), as part of the ADR that changes it.
