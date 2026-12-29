# Preflight Checklist

**When to run this:** before relying on a new deployment, and monthly
thereafter. A failed item is a stop condition — do not release keys or submit
work with any red item below.

**Who runs it:** the Vault operator, with the administrator available.

**Scope:** what can be checked against this repository and the shipped
binaries. `sagvd` runs the nine-stage flow ([02](02_recovery_flow.md)) for
every gate job (ADR 0015); where an item belongs to it, the section says so.

---

## 1. Build health

| Check | Command | Pass criterion |
| - | - | - |
| Local gate green | `make vault-gate` | Exit 0; last line `vault-gate: PASS` |
| Integration tests | `make test-integration` | Exit 0 (builds the real `sagvd`, `acp-compute` and keygen binaries and runs them as processes) |
| Reproducible build | `make verify-reproducible` | Ends with `reproducible-build check: PASS` |
| All binaries built | `make build`, then `ls bin/` | `sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap`, `acp-keygen`, `vgconsole`, `acp-demo` present |
| SBOM generable | `make sbom` | Writes `dist/sbom.spdx.json` without error |

`make vault-gate` runs the targets the Makefile names for it: `fmt-check`,
`vet`, `build`, `build-fips`, `build-cross`, `test`, `test-race`,
`test-fips140-only`, `test-doctrine`, `lint`, `terminology`,
`license-headers`, `dco`, `deploy-templates`, `vuln` (govulncheck),
`secrets` (gitleaks), `coverage-thresholds`, `dep-allowlist`, `dep-depth` —
17 of the 22 checks the CI workflow `.github/workflows/vault-gate.yml` runs
(`docs/doctrine/ci-security-policy.md` §1; the three builds are its check
03). The five the local target omits are integration tests, osv-scanner,
SBOM, verify-reproducible and the console's applications. Three of them are
the separate targets in the table; osv-scanner runs only in CI, and an
application is made on a machine of its system
(`deploy/console`). `lint`, `vuln`, `secrets` and `sbom` need
golangci-lint, govulncheck, gitleaks and syft installed.

Any failure here blocks — a Vault that cannot produce a clean gate cannot
responsibly handle continuity authority.

---

## 2. Doctrine health

All four are part of `make vault-gate`; run them alone to see the detail.

| Check | Command | Pass criterion |
| - | - | - |
| All 11 invariants green | `make test-doctrine` | Every `TestInvariant_NN` passes |
| Terminology clean | `make terminology` | No enforced deprecated name (`docs/doctrine/terminology.md` §4) anywhere in the tree |
| Dep allowlist respected | `make dep-allowlist` | Every direct dependency is in `scripts/dep_allowlist.txt` |
| Dep depth within cap | `make dep-depth` | No dependency chain deeper than 3 |

---

## 3. Key material

`internal/vault/keys/keys.go` defines four key purposes: `signing_authority`,
`signing_audit`, `sealing` and `signing_witness`. What the shipped binaries
load:

| Key | Config | Loaded by | Used for |
| - | - | - | - |
| Authority signing (the key file of its suite, ADR 0031: the 32-byte seed of an ed25519 or ml-dsa-87 key, the PKCS#8 PEM of an ecdsa-p384-sha384 key) | sagvd `keys.authority_signing` (`kid`, `seed_path`, `suite` — ed25519 when absent; the file is read as the suite says) | `sagvd` and all its subcommands | Signs every authority artifact of a gate job — the attestation, the session, each disclosure, the manifest, the gate verdict, the release decision (ADR 0015) — and cross-cloud handshake requests and key-release tokens, which each destination verifies against its `source_authority`. `sagvd identity` prints its public key |
| Session sealing (32-byte AES-256 key) | `keys.session_sealing` (`kid`, `material_path`) — the same kid and bytes in sagvd and every acp-compute | both daemons | sagvd seals every disclosure of a gate job under it — the genome's description, adapter and prompts, to the job's session; the worker opens them |
| Audit signing (the key file of its suite, as above) | sagvd `keys.audit_signing` (`kid`, `seed_path`, `suite`) | the `sagvd` daemon (required with `audit.log_path`, which gate jobs require), `sagvd crosscloud-restore`, `crosscloud-confirm` and `failover` (required when `crosscloud.enabled`); `sagvd identity` prints its public key | Signs the Return Path audit log and the cross-cloud audit log. It must stay the same for the life of the logs |
| Worker signing (the key file of its suite, as above) | acp-compute `keys.worker_signing` (`kid`, `seed_path`, `suite`) | `acp-compute` | Signs every CandidateOutputFrame; sagvd checks it against `workers.registry_path`, whose entries name each worker's `suite` beside its raw key (ed25519 when absent) |
| Simulated TEE seeds (32 bytes) | `tee.seed_path` in sagvd and acp-compute, with `tee.provider: "simulated"` | both daemons, off hardware | Sign each side's Return Path Evidence. On a SEV-SNP guest (`tee.provider: "gcp-sev-snp"`) there is no seed: the chip signs |

No binary loads a witness key.

On a hardware TEE, seal the secret files before the first start: `sagvd
seal-keys -config sagvd.json`, `acp-compute seal-keys -config
worker.json` and `acp-bootstrap seal-keys -config acp-bootstrap.json`
rewrite every secret file the config names, in place, sealed to the host
(the chip's derived key on SEV-SNP, which on EC2 is the fleet's; the vTPM on
TDX and on Azure, with or without a GPU; both under `gcp-sev-snp-vtpm`; ADR
0022, 0023, 0037, 0038), each bound to its name — the seeds and
the session sealing key, and the TLS keys and tokens too: `sagvd`'s mTLS
server key, cross-cloud client key and REST API token, `acp-compute`'s
mTLS client key, `acp-bootstrap`'s TLS server key and bearer token. The
daemons open them at start through the same paths (`acpctl sentinel
seal-key` does the same for the sentinel's seed on a primary). A file two
daemons read must be two files: give a destination that shares a host
with the authority its own copies before sealing. A sealed file does not
open on another host or, on a vTPM host, another boot. On EC2 it does: the
key there is the fleet's, and a file opens on every SEV-SNP guest of the
same launch measurement and guest policy, whoever runs it (ADR 0038,
[KNOWN_ISSUES](../../KNOWN_ISSUES.md) 19): guard a sealed file there, its
backups and the snapshots of its disk as you would the key itself. Keep a
copy of the key files from before they are sealed where the operator keeps
such things ([first deployment](09_first_deployment.md), §3 step 2), and
re-provision after an image change, as for the escrow key.

Checks:

1. Every key file has the form of its suite, a seed or an AES key its exact
   length; both daemons refuse to start otherwise (`… must be exactly 32
   bytes`). sagvd does not check the mode of
   its own key files — keep them 0600. (Genome key files passed to
   `crosscloud-restore -key-file` are refused if other users can read them.)
2. `sagvd identity -config PATH` prints `authority_kid`,
   `authority_public_key_pem`, `tee_measurement_hex`, for the simulated TEE
   `tee_public_key_pem`, and, when `keys.audit_signing` is set, `audit_kid`
   and `audit_public_key_pem`. Compare each with the copy pinned elsewhere:
   the authority key at every `acp-bootstrap` destination
   (`source_authority`), sagvd's measurement (and a simulated one's key) in
   each worker's `tee.peer.*` files, the audit key with your auditors.
3. At startup sagvd logs `sagvd authority signing identity` (kid,
   pubkey_hex), `sagvd session sealing identity` (kid) and one
   `sagvd accepted worker signing identity` line per registry entry;
   acp-compute logs `worker signing identity` (kid, pubkey_hex). Each worker
   line must match an entry in `workers.registry_path`.

If any key fails a check, do not start the daemon; escalate to the
administrator. A running Vault with a suspect key is worse than a Vault that
did not start.

---

## 4. TEE identities

What attests in this build:

- `sagvd` and `acp-compute` attest with the TEE they run on:
  `tee.provider: "gcp-sev-snp"` (AMD SEV-SNP through configfs-tsm),
  `"gcp-sev-snp-vtpm"` (the same chip, and the boot in the guest's vTPM),
  `"aws-sev-snp"` (EC2, the report under the provider's VLEK),
  `"gcp-tdx"` (Intel TDX), `"azure-sev-snp"` (an Azure SEV-SNP Confidential
  VM — the chip's report from the vTPM and a TPM quote) or `"azure-cgpu"`
  (an Azure confidential GPU VM — the chip, the vTPM and the H100), or
  `"auto"`, which asks the host; the measurement read from the hardware;
  or with the simulated TEE for development — Evidence signed by a key
  derived from `tee.seed_path`, measurement = SHA-256 of
  `tee.workload_descriptor` — which refuses to start unless
  `tee.insecure_simulation` is `true`. Each pins the other's TEE
  (`tee.peer`: the measurement, and per provider the AMD chain, the Intel
  PCS cache, NVIDIA's key-set cache, or the public key of a simulated peer); a
  mismatch fails the Return Path handshake (`sagvd return-path handshake
  failed`, `sagvd_handshake_failures_total{phase="handshake"}`).
- `acp-bootstrap` attests with the same TEEs, or in an AWS Nitro enclave
  (`"aws-nitro"`, ADR 0036), or, only with `insecure_simulation: true`, with
  the simulator.
  `acp-bootstrap identity -config PATH` prints `tee_provider` and
  `measurement_hex` (plus the attestor key for the simulator); they must match
  sagvd's verifier registry entry and allow-list (06). sagvd refuses a
  `simulated` registry entry unless `crosscloud.insecure_simulated_destinations`
  is `true`.

The `op.attestation_valid` and `op.attestation_ttl` sub-checks in
`/internal/validation/operational` belong to the nine-stage flow and run for
every gate job, over the job's own signed attestation (ADR 0015).

---

## 5. Witness log

Not applicable to a deployment. The witness transparency log
(`/internal/genome/witness`, an in-memory log) and fork detection
(`DetectFork` in `/internal/contracts/witness`) are libraries exercised by
tests; no shipped binary runs a witness log or publishes signed tree heads.

---

## 6. Cross-cloud release policy

No binary loads a policy bundle for the nine-stage flow. What governs key
releases today is read afresh by every `sagvd crosscloud-restore` run (06):

1. The allow-list (`crosscloud.policy_allow_list_path`): its `version` must
   equal `crosscloud.policy_version` or sagvd refuses to load it; every entry
   is a whole 32-, 48- or 64-byte measurement.
2. The verifier registry (`crosscloud.verifier_registry_path`): one entry a
   family, of `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`, `gcp-tdx`,
   `azure-sev-snp`, `azure-cgpu` and `aws-nitro`; a `simulated` entry only
   with `crosscloud.insecure_simulated_destinations`. Any other is refused.
3. The operator's stop list (`crosscloud.operator_stop.list_path`). Check it
   before installing it:
   `acpctl stop verify -in stop.json -pubkey operator.pem -kid operator-1`.
   A missing, edited or wrongly signed list stops every release; a list older
   than the newest serial in the audit log is refused. The same list, named
   by the daemon's top-level `operator_stop`, denies gate jobs at Trust
   Admission (ADR 0015): the daemon reads it again at every admission, so a
   stop-all written to `list_path` halts its releases at once, and a list
   with an older serial than one already consulted is refused.

Review the allow-list and the stop list every 30 days whether or not they
changed — the review is itself a policy-alignment signal.

---

## 7. Audit log continuity

`sagvd` writes two audit logs under `keys.audit_signing`: the Return Path
log (`audit.log_path`, required with gate jobs) and the cross-cloud log
(`crosscloud.audit_log_path`). Check each. It also keeps its job store
(`queue.path`, ADR 0026) — a bbolt file of its own, never the audit log's
— and says at start how many records it holds; a daemon without
`queue.path` warns that its queue is in memory.

1. `acpctl audit verify --audit <path> --audit-pubkey <audit.pem> --audit-kid <kid> --json`
   must report `"ok": true`.
2. For the cross-cloud log, its `event_count` and `tip` must equal the
   `audit_chain_length` and `audit_tip` of the last report of
   `crosscloud-restore`, `crosscloud-confirm` or `failover`, kept off the
   host. The daemon's log has no report: keep the `event_count` and `tip` of
   each check off the host, and the daemon's lines `sagvd audit log open`
   (`events` and `tip`, at every start) and `sagvd release authorized`
   (`audit_tip`). Its count is never below the last one kept, and the next
   start names the `events` and `tip` of a check made while it was stopped. A
   log whose tail was cut off still verifies; only this comparison shows it.

With segments (ADR 0027) the verifier reads the closed segments in
`audit.archive_dir` (`archive/` beside the file unless set; `--archive-dir`
names another place) before the live file, checks that each continues the
one before it and that each archive is the file the chain recorded when it
closed it, and lists them. Segments shipped off the host leave it unable to
reach genesis: verify them where they are, then pass `--from-tip <hash>` —
the tip they ended with, which the `AUDIT_SEGMENT_CLOSED` event after them
carries and the verifier's output names.

acpctl opens every file read-only — an archive's bytes are what the chain
records — and takes a shared lock that a running daemon's exclusive one
refuses (it gives up after 5 seconds): run it between releases, or on a
copy. A mistyped `--audit` path is refused, not created.

A discontinuity here is the canonical "is the audit log being replaced
under me?" signal. Treat as critical.

---

## 8. Running daemons

| Check | Command | Pass criterion |
| - | - | - |
| sagvd alive | `curl -fsS http://<health.listen_address>/healthz` | `ok` |
| sagvd ready | `curl -fsS http://<health.listen_address>/readyz` | `ready` (once the Return Path listener is bound) |
| Worker connected | sagvd log and `/metrics` | `sagvd session opened` lines; `sagvd_sessions_opened_total` rising |
| Host clock | `timedatectl show -p NTP -p NTPSynchronized -p TimeUSec`, then `chronyc tracking` for the source | `NTP=yes`, `NTPSynchronized=yes`; chrony's `Reference ID` is the source the deployment's record names (on a GCP guest: `metadata.google.internal`) |

Every audit event carries the daemon's clock (`internal/shared/time`, one
clock per process), and the chain is ordered by its index, not by time — but
the timestamps are what an auditor reads next to other systems' logs, and the
regulations a bank is held to ask for clocks synchronised to a documented
reference (the RTS on ICT risk management, Article 12(2)(f); PCI DSS 10.6).
Synchronising the host is the deployer's; this check says whether it is done.

`127.0.0.1:9091` is the default `health.listen_address` of both daemons.
`acpctl provision`, and each button with it, writes `127.0.0.1:9081` for sagvd
and `127.0.0.1:9082` for acp-compute. The REST API is a separate listener
(`http_api.listen_address`, default `127.0.0.1:9080`). On a shared host the
two health listeners need two addresses (`deploy/compose` uses 9092 for the
worker). sagvd refuses to start if `vault.listen_address` is not loopback and
`vault.tls.enabled` is false, or if `http_api.listen_address` is not loopback
and no bearer token of at least 32 characters is configured.

---

## 9. Exit conditions for preflight

**Green (all items pass):** you may rely on the deployment.

**Yellow (an item is degraded but not failed — for example, the allow-list
review is due within a day):** proceed only if the administrator records the
degradation in writing.

**Red (any item fails):** do not release keys or submit work. Escalate,
remediate, re-run preflight.

Record the outcome of every run — date, commit, the audit tip you compared —
outside the system. There is no audit event kind for preflight results, and
nothing appends one.

---

_Document history: 2026-09-14 — checked line by line against the code; commands and names the binaries do not have were removed._
