# Assurance case

The argument that this software meets its security requirements: the
requirements, the trust boundaries, the design principles and where each is
applied, the common weaknesses and what counters each, and what is left over.
Every statement leads to a file of the tree, to a test that fails when the
statement stops being true, or to a record named in
[`VERIFIABLE-CLAIMS.md`](../../VERIFIABLE-CLAIMS.md).

## 1. Security requirements — what a user can and cannot expect

The product is the authority daemon `sagvd`, which is also each custodian of a
genome's key; the worker inside the TEE, `acp-compute`; `acp-bootstrap`, which
is the standby and each server of a fleet; the operator's CLI `acpctl`; the
person's console `vgconsole`; and the Python worker under `workers/genome`.

A user can expect:

1. **A sealed genome is confidential, and its integrity is checked when it is
   opened.** It is AES-256-GCM segments under a fresh key that is not in the
   file. One flipped byte is refused ([C3](../../VERIFIABLE-CLAIMS.md#c3)).
2. **A genome's key goes only to an attested destination on the allow-list.**
   The authority verifies the destination's evidence against the operator's
   policy and records the decision before any key moves
   ([C8](../../VERIFIABLE-CLAIMS.md#c8), [C14](../../VERIFIABLE-CLAIMS.md#c14),
   ADR 0011). Under a policy that names custodians each holds a share, more than
   half of them must each decide, and no machine holds the key but the one that
   uses it ([C63](../../VERIFIABLE-CLAIMS.md#c63), ADR 0042).
3. **What was restored is what was sealed, and the verdict is signed.** The
   equivalence gate holds the restored model to sealed reference fixtures and
   says EXACT, EQUIVALENT or FAIL. The authority signs a verdict that passes; a
   standby's stands in the receipt its TEE signs. A FAIL is on the record and
   releases nothing ([C16](../../VERIFIABLE-CLAIMS.md#c16),
   [C19](../../VERIFIABLE-CLAIMS.md#c19), ADR 0008).
4. **Every decision is on an append-only, hash-chained record** that a third
   party can verify afterwards
   ([Observability](../operator/04_observability.md)).
5. **The binaries are what the source says.** Every release has reproducible
   builds, keyless signatures and SLSA Build Level 3 provenance
   ([C9](../../VERIFIABLE-CLAIMS.md#c9), [Supply chain](supply_chain.md)).
6. **The operator can stop it with one signature.** Under the stop no key is
   released, no job is admitted and none goes on. An older list put in its
   place, or one signed for another server, does not undo a stop pressed at a
   console (ADR 0010). Under a policy that names a fleet the running model stops
   too, and a server that stops hearing the custodians of its policy stops the
   model by itself ([C64](../../VERIFIABLE-CLAIMS.md#c64), ADR 0045).
7. **A person can check a machine on their own computer** before they believe
   anything it shows ([C60](../../VERIFIABLE-CLAIMS.md#c60), ADR 0039).

A user cannot expect:

- protection against a TEE vendor that is compromised, or against a side channel
  of the hardware that nobody has disclosed;
- any daemon in a Nitro enclave but the one that receives a key;
- resistance to a quantum adversary beyond what the connections' key agreement
  (ML-KEM-768 beside X25519) and the suites of the chosen profile give
  (ADR 0029, 0031);
- an authority that goes on when so many custodians are lost at once that those
  left cannot give a key back;
- safety against an operator who signs a bad policy.

All limits are in [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md).

## 2. Threat model and trust boundaries

The [threat model](threat_model.md) is STRIDE per platform and for the control
plane, each threat with the [control](../compliance/controls.md) that answers
it. The boundaries, named here for the rest of the argument:

| Boundary | What crosses it | What guards it |
| --- | --- | --- |
| B1 Operator ↔ authority (`acpctl`, REST API ↔ `sagvd`) | job submissions, the policy, the stop list | the operator's signature on the policy and on the stop list; the REST API stays on the loopback, or asks for a bearer token of at least 32 characters and leaves the network to the deployer, for it has no TLS settings; every job it takes is on the record |
| B2 Authority ↔ worker (`sagvd` ↔ `acp-compute`, the Return Path) | attestation evidence, jobs, sealed material, candidate outputs | mutual TLS 1.3 off the loopback (`MinVersion: tls.VersionTLS13` in every daemon, no `InsecureSkipVerify` in the product); attestation both ways in the handshake, the worker's measurement pinned; every later frame bound to that handshake; the candidate under the worker's own signature |
| B3 Worker ↔ hardware (`acp-compute` ↔ `/dev/sev-guest`, vTPM, GPU) | measurements, reports, sealed keys | the platform's own attestation and sealing; the product reads reports and does not trust the host |
| B4 Authority ↔ its storage (audit log, keystore) | audit events, keys at rest | append-only bbolt with a hash chain; key files that each daemon's `seal-keys` seals to the chip or its vTPM, as `acpctl provision` and the deploy buttons have it do (a file in clear is read as well); no key is handed to the logger |
| B5 Source ↔ binary (the build and release) | the code, its dependencies, the toolchain | pinned toolchain and actions, reproducible builds, keyless signing, SLSA provenance, signed tags with pinned signers |
| B6 Custodians ↔ the primary, the standby, a fleet's servers and one another | shares of keys, words, boards, statements, receipts, copies of sealed generations | every document signed by its sender; one that admits a machine also carries the report of its chip, taken for the asker's fresh number or, in a custodian's word, for the heartbeat it answers; shares held to commitments the sentinel signed; TLS 1.3 off the loopback |
| B7 A person ↔ the machines (`vgconsole` ↔ `sagvd`) | the chip's answer, the record, the stop, an order to move | mutual TLS 1.3 against a list of people's own keys; the evidence and the record verified on the person's computer; the roles held by the server; the stop and an order signed with a key no server has |

Assets: session secrets, model weights, the audit chain, attestation evidence,
sealed material, the keys that sign releases. The risks accepted at each
boundary are in the threat model's table "Cross-platform residual risks".

The maintainers reviewed these boundaries in
[October](https://github.com/vault-genome/evidence/blob/main/reviews/2026-10.md)
and, with B6 and B7, in
[December 2026](https://github.com/vault-genome/evidence/blob/main/reviews/2026-12.md).

## 3. Secure design principles, and where each is applied

| Principle | Where it is applied | What fails if it is dropped |
| --- | --- | --- |
| **Fail-safe defaults** | what is not proven is refused and never repaired: a job whose attestation, session or manifest does not check, whatever the gate said; a key-release token for another measurement, handshake or decision; a failover policy the operator's key did not sign, or with a field the program does not know; a restore receipt that its machine's evidence does not vouch for; an audit log with a link or a signature that does not verify, on which `sagvd` does not start; a configuration or a registry with a name the daemon does not know or one given twice (`internal/shared/safejson`) | the refusal tests: `internal/validation/operational/operational_test.go`, `internal/bootstrap/crosscloud/receiver_test.go`, `internal/vault/failover/policy*_test.go`, `internal/genome/receipt/receipt_test.go`, `internal/audit/chain/persistent_test.go`, `internal/contracts/*/refusals_test.go` |
| **Least privilege** | `sagvd` issues jobs and cannot run worker code; the worker dials the authority, never the reverse; a custodian holds a share and no key; a person has the role the server gives their key; a workflow's token reads, and a job that writes names what it writes; containers run as non-root, `sagvd`'s from a distroless image and the worker's from Python's slim one, each pinned by its digest | `test/doctrine/workflow_tokens_test.go`; Scorecard Token-Permissions; the compose files |
| **Complete mediation** | a frame of the Return Path is decoded into the one body its type names; a candidate is taken only under its worker's signature; every key release passes the policy and is recorded before it moves (`FAILOVER_DECIDED` precedes the move) | the transport's refusal tests; the doctrine invariants in `test/doctrine/` |
| **Economy of mechanism** | the primitives are the Go standard library's: Ed25519, ECDSA P-256/P-384, ML-DSA-87, X25519, AES-256-GCM, SHA-256/384/512, and for every key encapsulation across clouds and in escrow RFC 9180 HPKE (`crypto/hpke`) under a named suite that the profile allows (ADR 0029, 0031); written here are encodings and one thing no library gives, a key in shares: Shamir's under Pedersen's commitments over the library's P-384 (`internal/genome/keyshare`, ADR 0042), with no branch or table on a secret and no secret multiplied by a secret; 5 direct dependencies, each justified under `docs/dependencies/` | the gate's allowlist and depth checks (`scripts/check_dep_allowlist.sh`, `check_dep_depth.sh`); the suites against RFC 9180 and draft-ietf-hpke-pq (`internal/vault/kms/suite_test.go`); the shares against the vectors of RFC 9380 and RFC 9591, every case of a small field, and a second reader in another language (`tools/keyshare`) |
| **Separation of privilege** | a genome's key is escrowed to the authority when it is sealed and released only against attestation and policy; no custodian can release it alone, and more than half must each decide by their own clock and their own copy of the record; two maintainers review every governed path (`CODEOWNERS`); a release is cut from a tag that one of them signed with a key pinned in the tree (`.github/allowed_signers`, `GOVERNANCE.md`) | branch protection, `allowed_signers` |
| **Open design** | the design is in the [decisions](../adr/README.md); the protocols are modelled and the verdicts recorded (`formal/`); every claim leads to its record; anyone rebuilds the binaries byte for byte (`make verify-reproducible`) | the claims register, the reproducible-build check |
| **Defense in depth** | attestation, policy, signed verdicts and the audit chain, each checkable without the others | — |
| **Psychological acceptability** | `acpctl` prints what it refused and why; [Preflight](../operator/01_preflight.md) says what to check before relying on a deployment; the console says in plain words what a machine proved and what it did not | `cmd/vgconsole/console_test.go`, which holds its words |

## 4. Common implementation weaknesses, and what counters each

| Weakness class | Counter | Where it is enforced |
| --- | --- | --- |
| Memory safety (overflows, use-after-free) | the daemons and the command-line programs are Go, built with `CGO_ENABLED=0`: no C is linked into them. The console's window is C on Linux and C++ on Windows; it shows the page of `vgconsole`, which runs beside it, and verifies and decides nothing. It is compiled with the compiler's protections (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`; `/guard:cf`, `/sdl`), and a warning fails its build. On every change it is also made and tried with AddressSanitizer in it | the build; the gate (`.github/workflows/apps.yml`); `deploy/console/make-linux-app.sh`, `deploy/console/make-windows-app.ps1` |
| Untrusted input (parsers, encodings, wire frames) | every contract is validated by an allow-list before it is used, and a frame is bounded before it is read; 21 fuzz targets (`Fuzz*`, run by `make fuzz`) cover what is parsed here and comes from elsewhere: the evidence of each kind of chip, the frames and first messages of the Return Path, canonical JSON, the files a person writes; their seeds, genuine evidence among them, run with the tests of every change | `go test` in the gate |
| Injection (logs, commands, paths) | structured `slog` with typed attributes; an identifier from a request reaches a log line only through `logSafe`, which strips carriage returns and newlines, so a caller cannot forge a record; a program the product starts (the gate's process, a tripwire's probe, the model's commands, `tpm2-tools`) is started by its argument list, never through a shell | CodeQL `security-and-quality` and Semgrep on every pull request |
| Cryptographic misuse | the standard library's primitives, and the arithmetic of shares over them (§3, economy of mechanism); fresh keys and nonces from `crypto/rand`; sealing bound to its AAD; TLS 1.3 only, with certificates verified by default; constant-time comparison (`crypto/subtle`) where secrets are compared | code review on governed paths; the refusal tests |
| Secrets in logs, files or exports | the logger is given identifiers, names and counts, and seeds and sealing keys never; code review on the governed paths holds this, not a `LogValuer`, which the tree does not have; the doctrine invariant `TestInvariant_07_NoRawExport` rejects any write sink outside the allow-list; gitleaks reads the full history | `test/doctrine/`; the gate; `CODEOWNERS` review |
| Vulnerable dependencies | govulncheck (reachability) on the Go modules and osv-scanner (presence) on every list of packages in the tree, the worker's Python runtime among them; Dependabot for Go, the actions and the bases of the images; an ignored advisory has its reason and a last day (`osv-scanner.toml` beside its list) | the gate, every pull request |
| Supply chain of the build | the toolchain pinned by version, every action by commit (SLSA's two generators by the release tag, by which `slsa-verifier` knows them), container images by digest, Python wheels by hash; SBOM, keyless signatures and SLSA provenance on every release; signed tags with the signers pinned in git | `release.yml`; [Supply chain](supply_chain.md) |
| Concurrency errors | the race detector on every package in the gate | `make test-race` |
| Insufficient testing | statement coverage of 90 % overall and a threshold for each package; mutation testing once a week, with a floor for each package; doctrine invariants as tests | `scripts/coverage_check.sh`; `scripts/mutation.sh`; `mutation.yml` |
| Silent drift between documentation and code | the CLI reference is generated from the binaries; every claim cites its record; every test, file, claim and decision that this page, the threat model and the control catalogue name is held to the tree | `make cli-reference`; `VERIFIABLE-CLAIMS.md`; `test/doctrine/catalogue_test.go` |

## 5. What this argument does not cover

- **The TEE vendors' silicon and firmware**, and side channels not yet public.
  The threat model's table has the compensating controls.
- **The Python worker's runtime** (torch, transformers). It is installed by hash
  from locks and scanned; of its own code the argument covers only how the
  product loads it: local files only, no remote code.
- **A malicious maintainer.** Two maintainers review every governed path and the
  build is reproducible, which lets a buyer check; it does not prevent a
  colluding pair.
- **The hardware kits** under `scripts/hardware-test/`. They measure the
  product, are not part of it, and their scripts are held to a lower bar.

## 6. Maintenance

This case is reviewed with the threat model. A decision that changes a boundary
of §2 (a new TEE backend, a new network listener, a new key release path)
changes this page with it.
