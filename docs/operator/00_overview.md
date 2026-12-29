# Operator overview

Which program does what in a deployment of Vault Genome, who decides what, and
which page of this guide has the steps.

## 0. The programs

| Program | What it does |
| - | - |
| `sagvd` | The authority, also called the Vault, or one of the [custodians](07_failover.md#under-a-policy-that-names-custodians) that hold its key in shares. It listens for workers on the Return Path (mutual TLS is required off loopback), takes jobs on its REST API (`POST /v1/jobs` names a sealed genome in `genome.bundle_dir`, `GET /v1/jobs/{id}` shows the gate's signed verdict) and answers `/healthz`, `/readyz` and `/metrics` on its health listener. Every decision about a job is in its signed audit log (`audit.log_path`). Where `queue.path` is set, accepted jobs are on disk, and a restart admits again what was queued or in flight. |
| `sagvd identity` | Prints the keys and measurements that other hosts pin |
| `sagvd crosscloud-restore`, `sagvd crosscloud-confirm` | Release a genome's key to an attested destination, and confirm its restore ([06](06_cross_cloud_restore.md)). They write an audit log of their own (`crosscloud.audit_log_path`) |
| `sagvd failover` | Carries out the operator's failover policy when the primary is compromised or dies ([07](07_failover.md)); keeps a fleet, whose model moves from server to server by itself ([11](11_fleet.md)) |
| `acp-compute` | The worker. It dials the Return Path and runs one gate job per session: it restores the sealed genome's model in memory through the `vg_genome` door and answers the genome's prompts |
| `acp-bootstrap` | The destination. It receives genome keys, restores genomes and signs receipts. On a server of a fleet it also runs the model and seals it |
| `acpctl` | The administrator's command line (§1.3) |
| `acp-keygen` | Writes what a deployment starts from: the signing seeds, the session sealing key, the Return Path's private PKI, the REST API token and the worker registry ([09](09_first_deployment.md)) |
| `vgconsole` | The application a person without a terminal opens on their own computer: what was checked, what was done, a restore check, the emergency stop ([10](10_console.md)) |
| `acp-demo` | The demonstration on a simulated chip. A release does not carry it |

`make build` builds all of them. Every command and flag is in the
[command-line reference](../reference/cli.md), every call and error in the
[API reference](../reference/api.md).

A program attests with the chip it runs on, which `tee.provider` names:

| `tee.provider` | The machine | What signs | Runbook |
| - | - | - | - |
| `gcp-sev-snp` | Compute Engine, AMD SEV-SNP | the chip | [real-tee-sev-snp](runbooks/real-tee-sev-snp.md) |
| `gcp-sev-snp-vtpm` | the same | the chip; the vTPM, for the boot | [real-tee-gcp-sev-snp-vtpm](runbooks/real-tee-gcp-sev-snp-vtpm.md) |
| `aws-sev-snp` | EC2, AMD SEV-SNP | the provider's key (VLEK), which travels with the report | [real-tee-aws-sev-snp](runbooks/real-tee-aws-sev-snp.md) |
| `gcp-tdx` | Intel TDX | a TDX quote | [real-tee-tdx](runbooks/real-tee-tdx.md) |
| `azure-sev-snp` | an Azure SEV-SNP Confidential VM | the chip, whose report the vTPM holds; the vTPM | [real-tee-azure-sev-snp](runbooks/real-tee-azure-sev-snp.md) |
| `azure-cgpu` | an Azure confidential GPU VM | the chip, the vTPM and the H100 | [real-tee-azure-cgpu](runbooks/real-tee-azure-cgpu.md) |
| `aws-nitro` | an AWS Nitro enclave, with `acp-bootstrap` in it and nothing else | the Nitro hypervisor | [06](06_cross_cloud_restore.md) |
| `auto` | `gcp-sev-snp`, `aws-sev-snp`, `gcp-tdx` or `azure-sev-snp`, whichever the daemon finds | | |
| `simulated` | a laptop or CI, with `tee.insecure_simulation: true` | a key in a file, and no chip: it is for tests | |

What each can pin and what it cannot:
[KNOWN_ISSUES.md](../../KNOWN_ISSUES.md#chips-and-clouds).

## 1. Who decides, and who executes

The authority decides and the compute plane executes, by different programs
under different keys. The split is one of the invariants that
`test/doctrine/invariants_test.go` holds the code to
([ADR 0004](../adr/0004-doctrine-invariants-as-tests.md)).

### 1.1 Vault operator

Runs `sagvd`, which decides everything that lets a model go on: intake, trust
admission, session, policy, the order of disclosure, release, and the record of
each. With `sagvd crosscloud-restore` the operator releases a genome's key to an
attested destination that is on the allow-list and not on the signed stop list.
The daemon goes by `operator_stop`, and denies gate jobs at trust admission. Where
that names another file, put the stop list there too.

Holds:

- `keys.authority_signing`, which signs every authority artifact of a gate job,
  the cross-cloud handshakes and the key-release tokens
- `keys.session_sealing`, the AES-256 key shared with the workers
- `keys.audit_signing`, which signs both audit logs; gate jobs and cross-cloud
  releases need it
- both audit logs, the allow-list, the verifier registry, and the operator's
  public key for the stop list

Must not run a model. The Vault does light work; a worker does the heavy part.

### 1.2 Compute-plane operator

Runs `acp-compute`, on one host or several. A worker may execute, and no more.
Each side of its handshake checks the other's TEE evidence against pinned
values. It then receives one JobRequest, whose components (the genome's
description, its adapter, the prompts of its fixtures) are sealed under the
session sealing key, and returns the model's outputs in a CandidateOutputFrame
signed with its worker key. It never sees the reference outputs, writes nothing
of the genome and cannot issue a ReleaseDecision: `sagvd` judges what it
returns.

Needs:

- a TEE to attest with (§0), and a pin of the authority's TEE in `tee.peer`
  ([09](09_first_deployment.md), §3)
- the same `keys.session_sealing` key ID and key as `sagvd`
- a worker signing key, whose key ID and public key are listed in the file that
  `workers.registry_path` names in the authority's configuration
- a `genome.door.command` that runs the `vg_genome` door (`workers/genome`:
  Python 3.12, the pinned torch and transformers)
- a local copy of the public base model, whose files hash to what the genome's
  manifest says

Must not log, keep or forward disclosed plaintext outside the session. That is
invariant 7, "No raw export".

### 1.3 Administrator

Runs `acpctl`, and holds the operator's key that signs stop lists and failover
policies.

| Command | Purpose |
| - | - |
| `acpctl provision`, `provision authority`, `join`, `pin-worker` | Stand up a deployment on one host or two: key material, configurations, identities, pins, sealed key files ([09](09_first_deployment.md)) |
| `acpctl status`, `audit query`, `audit verify`, `lineage` | Read an audit log: its summary, its events, its chain and signatures, the events of one session or manifest ([04](04_observability.md)) |
| `acpctl genome seal`, `open` (alias `rewind`), `verify`, `inspect`, `chain`, `lineage`, `gate` | Seal, restore and check genome bundles |
| `acpctl stop keygen`, `issue`, `verify` | Make and check the operator's signed stop list ([06](06_cross_cloud_restore.md)) |
| `acpctl escrow keygen`, `recovery-keygen`, `recover` | The operator's side of escrow ([06](06_cross_cloud_restore.md)): a plaintext escrow key, for the simulated TEE only; the recovery key a sealed escrow key is wrapped to; opening a recovery envelope for `sagvd escrow-provision -stdin` |
| `acpctl sentinel keygen`, `identity`, `seal-key`, `arm`, `rearm`, `watch` | On the primary ([07](07_failover.md)): keep a running model's state sealed, generation by generation, each record attested by the primary's TEE (`--tee`), and report a tripwire that fires. `identity` prints what the operator pins |
| `acpctl failover issue`, `verify` | Sign and check the failover policy ([07](07_failover.md)): the sentinel, the primary's TEE, the standby, the triggers and the `stopped` grace; with `--fleet-server`, a fleet in place of the standby ([11](11_fleet.md)) |
| `acpctl tee fetch-amd-chain`, `prefetch`, `cache-status` | Fetch AMD's chain for `amd_cert_chain_path`; fill the verifiers' caches before a host is cut off, and show what they hold ([air gap](runbooks/air_gap.md)) |
| `acpctl attest nitro` | Check a captured AWS Nitro attestation document offline |
| `acpctl console invite`, `fleet-pass` | Make the pass a person opens in their console ([10](10_console.md)) |

No command of `acpctl` issues a ReleaseDecision or appends to an audit log.

## 2. The nine stages

`sagvd` takes every gate job through nine stages, for `runtime.max_sessions`
workers at once: one unless set. `sagvd_sessions_active` says how many are at
work now. The Vault decides at every stage but the fifth, which is the worker's.

| # | Stage | Code | What it does | On the record |
| - | - | - | - | - |
| 1 | Recovery Request | `internal/vault/intake` | `Intake.Admit`, at `POST /v1/jobs`: well-formed, no duplicate | `REQUEST_RECEIVED` |
| 2 | Trust Admission | `internal/vault/trust` | `Admission.Evaluate`: the stop list, the policy profile, the attested peer; a signed `AttestationResult`. The stop list is asked again before stage 4 and before a release | `TRUST_EVALUATED` |
| 3 | Trusted Session | `internal/vault/session` | one session for each admitted job, in memory | `SESSION_ISSUED` |
| 4 | Staged Disclosure | `internal/vault/disclosure` | the genome's model side, component by component; a signed manifest | `DISCLOSURE_AUTHORIZED` for each, then `MANIFEST_ISSUED` |
| 5 | Delegated External Compute | `internal/compute/worker` | the model restored through the door | |
| 6 | Return Path | `internal/compute/returnpath` | the candidate comes back | `CANDIDATE_RECEIVED` |
| 7 | Validation | `internal/validation/service` | six operational checks over the job's own artifacts, and the gate's two verdicts | `VALIDATION_*` |
| 8 | Release Decision | `internal/vault/orchestration` | `Flow.Decide`: a signed `ReleaseDecision`, which is a release, a refusal, or a refusal at trust | `RELEASE_DECIDED` |
| 9 | Audit | `internal/audit` | `Flow.Seal` closes on the tip of the hash chain; a refusal by validation goes through the incident service | |

The legal steps from stage to stage are the table in
`internal/vault/orchestration/state.go`, and any other step is refused
([ADR 0015](../adr/0015-one-binary-drives-the-nine-stages.md)).
[02](02_recovery_flow.md) has the stages in detail.

## 3. What the Vault is not

- It is not a model server. `sagvd` holds no model and takes no prompt. The
  model answers on the primary, or on a standby that has become one, through a
  process of the compute side (`vg-genome answer`), and each answer names its
  genome ([ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md)).
- It is not a backup target. It stores no model weights, only genomes and the
  objects that govern their disclosure.
- It is not a key management service. It uses one inside; keys are one part of
  what it does.
- It is not a disaster-recovery tool. Disaster recovery keeps artifacts. The
  Vault is about the right and the ability to rebuild a working model in a new
  trusted environment.

## 4. The pages of this guide

| Page | What it is for |
| - | - |
| [01](01_preflight.md) | What to check before relying on a deployment |
| [02](02_recovery_flow.md) | The nine stages of a gate job: what each checks, and what it leaves on the record |
| [03](03_incident_response.md) | What the incident service does with a failed job, and what the operator does |
| [04](04_observability.md) | How to prove, afterwards, what happened |
| [05](05_release_procedure.md) | How a release is made: signed tag, SBOM, cosign, SLSA |
| [06](06_cross_cloud_restore.md) | Releasing a genome's key to an attested destination and confirming its restore |
| [07](07_failover.md) | The sentinel on the primary, the failover policy, and the executor that moves a genome to the standby |
| [08](08_upgrading.md) | Which releases are supported, what each one changed, how to upgrade and how to go back |
| [09](09_first_deployment.md) | From a verified release to the first model that is gated |
| [10](10_console.md) | A person's hands on a deployment, from their own computer |
| [11](11_fleet.md) | A fleet, whose model moves from server to server by itself |
| [Limits](limits.md) | What was measured, and on which machine |
| [Triage](triage_table.md) | From a signal to the first action |
| [`runbooks/`](runbooks/) | Disaster recovery, a host with no route out, the delegated verifier, day 2 on AWS and on Azure, and the chips of §0 |

Before an operation this guide does not cover, ask:
[SUPPORT.md](../../SUPPORT.md).
