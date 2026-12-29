# Reference design 01: a bank that keeps its models across two clouds

A bank fine-tunes its own models: credit decisions, transaction monitoring,
document extraction. Each took a team weeks to validate. This design keeps such a
model as a sealed genome in one cloud and brings it back in another, on a
machine that proves its chip first, with every decision on a record that a third
party can verify. One command plays it on real machines
([below](#prove-it-in-the-banks-own-project)). The bank is an example, not a
customer.

| | |
| --- | --- |
| Regime | DORA and its regulatory technical standards on ICT risk management (EU); 23 NYCRR Part 500 (New York); the bank's own model-risk framework; PCI DSS only where a deployment touches cardholder data. Requirement by requirement: [banking](../compliance/banking.md) |
| Primary | Google Cloud. The release authority on an AMD SEV-SNP Confidential VM (`gcp-sev-snp`), the workers on SEV-SNP or Intel TDX (`gcp-tdx`) |
| Standby | Azure. An AMD SEV-SNP Confidential VM (`azure-sev-snp`) for a model that runs on a CPU, an NCC H100 v5 (`azure-cgpu`) for one that needs a GPU |
| License | AGPL-3.0-or-later, or the [commercial license](../../COMMERCIAL-LICENSE.md) for integrations whose source stays closed ([ADR 0003](../adr/0003-agpl-commercial-dual-licensing.md)) |

## Architecture

```
  The operator's computer: the key that signs policies and stop lists (acpctl);
  the console (vgconsole), over mutual TLS 1.3, the chip verified here
        │
        ▼
  ┌─ Google Cloud, region A ─────────────────────────────────────────────────┐
  │  sagvd, the release authority: a SEV-SNP Confidential VM                 │
  │    key files and escrow key sealed to the chip; jobs on disk;            │
  │    the audit log in closed segments → the bank's archive store           │
  │       │ the Return Path: attested handshake, sealed parts, verdict       │
  │       ▼                                                                  │
  │  acp-compute, the workers: SEV-SNP or TDX, each pinned by measurement    │
  │                                                                          │
  │  the primary, where a model is trained: a SEV-SNP Confidential VM        │
  │    acpctl sentinel watch seals its state and reports an intrusion        │
  └──────────────────────────────────────────────────────────────────────────┘
        │ sagvd failover: on an intrusion, on silence
        ▼
  ┌─ Azure, region B ────────────────────────────────────────────────────────┐
  │  acp-bootstrap, the standby: a SEV-SNP Confidential VM, or an NCC H100   │
  │    v5 that attests its chip, its vTPM and its GPU together. Only then    │
  │    it gets the key, restores the model, runs the gate, signs a receipt   │
  └──────────────────────────────────────────────────────────────────────────┘
  Optional: a Verifier (Veraison) on a machine of the bank's, which appraises
  the evidence of the authority and of the workers over mutual TLS
```

| The bank needs | What answers it | Decision | Claim |
| --- | --- | --- | --- |
| A model that can be stored and copied without being readable | The fine-tune's difference from its base, sealed as a genome. The key is not in the file | [ADR 0011](../adr/0011-genome-v3-and-attested-self-restore.md) | [C1](../../VERIFIABLE-CLAIMS.md#c1), [C3](../../VERIFIABLE-CLAIMS.md#c3) |
| A key that no stolen disk gives away | The genome's key is in escrow with the authority, whose escrow key, seeds and TLS keys are sealed to its chip | [ADR 0016](../adr/0016-escrow-key-sealed-to-the-release-host.md), [ADR 0023](../adr/0023-the-daemons-key-files-sealed-to-the-host.md) | [C14](../../VERIFIABLE-CLAIMS.md#c14), [C24](../../VERIFIABLE-CLAIMS.md#c24) |
| A model that opens only on a known machine | The authority and each worker present their chip's report, bound to the session's challenge, before anything is released. A peer of another family is refused by name | [ADR 0014](../adr/0014-return-path-on-the-record-and-on-hardware.md) | [C12](../../VERIFIABLE-CLAIMS.md#c12), [C15](../../VERIFIABLE-CLAIMS.md#c15), [C36](../../VERIFIABLE-CLAIMS.md#c36), [C17](../../VERIFIABLE-CLAIMS.md#c17) |
| Hosts in two clouds, joined by three commands | `acpctl provision authority` makes the keys and a bundle for the worker's host, `provision join` sets that host up from it and seals its keys there, `provision pin-worker` pins its measurement | [ADR 0028](../adr/0028-provisioning-across-two-hosts.md) | [C37](../../VERIFIABLE-CLAIMS.md#c37), [C39](../../VERIFIABLE-CLAIMS.md#c39) |
| Proof that what came back is the same model | The gate runs the test questions sealed with the genome. EXACT on the runtime that sealed it, EQUIVALENT within the tolerance elsewhere; the integer door gives the same bytes on a CPU and a GPU | [ADR 0020](../adr/0020-the-integer-door-for-the-lora-worker.md) | [C4](../../VERIFIABLE-CLAIMS.md#c4), [C5](../../VERIFIABLE-CLAIMS.md#c5), [C19](../../VERIFIABLE-CLAIMS.md#c19) |
| The model back when its server is attacked or falls silent | A policy the operator signed in advance names the primary, the standby and the triggers. The key moves once, to the standby that attested, and the decision is on the record first | [ADR 0012](../adr/0012-sentinel-and-policy-driven-failover.md), [ADR 0017](../adr/0017-limits-on-the-primarys-word.md) | [C8](../../VERIFIABLE-CLAIMS.md#c8), [C18](../../VERIFIABLE-CLAIMS.md#c18), [C22](../../VERIFIABLE-CLAIMS.md#c22), [C35](../../VERIFIABLE-CLAIMS.md#c35) |
| A record for the auditor and the regulator | Every decision is signed and chained before it takes effect. The log closes into archives the daemon never deletes, and `acpctl audit verify` checks them with the public key alone. The immutable store they are copied to is the bank's | [ADR 0027](../adr/0027-the-audit-log-in-closed-segments.md) | [C38](../../VERIFIABLE-CLAIMS.md#c38), [C48](../../VERIFIABLE-CLAIMS.md#c48) |
| An appraisal outside the daemons, if it wants one | Both daemons send the other side's evidence to the bank's Verifier and judge its answer under the bank's policy. Without a verdict nobody is admitted. The standby's evidence `sagvd` always judges itself | [ADR 0025](../adr/0025-any-hardware-rats-roles-not-cloud-adapters.md) | [C31](../../VERIFIABLE-CLAIMS.md#c31) |

## A job, end to end

1. The model's team seals the fine-tune with `acpctl genome seal`. Its key goes
   to the authority: in a file (`--key-out`), or in an envelope that only the
   authority's escrow key opens (`--escrow-to`).
2. The operator submits a job to the authority's API. `REQUEST_RECEIVED` is on
   the record before the job is queued.
3. A worker opens a session, and the handshake carries both chips' reports.
   `TRUST_EVALUATED` records the verdict and, for a GPU host, what the verifier
   found in the GPU's report ([C20](../../VERIFIABLE-CLAIMS.md#c20)).
4. The authority releases the genome's parts, sealed for this session. The
   worker restores the model in memory and answers the test questions.
5. The authority judges the answers and signs the verdict. `RELEASE_DECIDED`
   closes the job.
6. The operator, the auditor or the regulator verifies the record and asks it
   about any request: `acpctl audit verify`, `acpctl audit query --request <id>`,
   `acpctl lineage`.

[The recovery flow](../operator/02_recovery_flow.md) has every stage with its
checks and events.

## Measured

| What | Measured | Claim |
| --- | --- | --- |
| This design, from the command to the third party's verdict | 317 s | [C41](../../VERIFIABLE-CLAIMS.md#c41) |
| A job on a CPU worker, a tiny model and 6 test questions | 5.2 s | [C41](../../VERIFIABLE-CLAIMS.md#c41) |
| A job on an H100, a model of 7 billion parameters | 18.5 s and 57.5 s in two runs | [C17](../../VERIFIABLE-CLAIMS.md#c17) |
| From an intrusion on Google Cloud to the model proven on an H100 at Azure | RTO 24.99 s and 20.99 s, RPO 12 s | [C18](../../VERIFIABLE-CLAIMS.md#c18) |
| The same after 15 s of silence | RTO 25.80 to 26.24 s in four runs, RPO 21 to 24 s | [C35](../../VERIFIABLE-CLAIMS.md#c35) |
| The authority's server deleted during a job, until a new one has done it | 224 to 236 s; 489 s with a slow package mirror | [C28](../../VERIFIABLE-CLAIMS.md#c28) |
| One authority and three workers for an hour | 1609 jobs, every one EXACT; five segments of the log closed | [C38](../../VERIFIABLE-CLAIMS.md#c38) |

These are figures of test machines and no level of service. None is the latency
of a model's own answers. The bank runs the same kits in its own accounts and
sets its figures beside these.
[Limits, as measured](../operator/limits.md) has the rest, with the machines.

## Prove it in the bank's own project

```bash
scripts/hardware-test/reference-design-01/run.sh <gcp-project> [zone-a] [zone-b] [profile]
```

[The kit](../../scripts/hardware-test/reference-design-01/README.md) needs two
SEV-SNP Confidential VMs in two regions of Google Cloud for about fifteen
minutes. It runs under the profile that the bank's policy names, `general`,
`fips` or `cnsa`, and writes `REPORT.md` with the figures of that run.

First comes the job of the six steps above. Then the standby attests, gets the
key, restores the model, signs a receipt with its chip and passes the gate. Four
attempts are refused, each with its reason: a thief with the sealed key files, a
worker that is not the pinned one, a release to a machine the allow-list does
not name, and a release under the operator's stop. Last, the machine that ran
the kit verifies both audit logs with `acpctl` and the published key, as a third
party would. On record: [C41](../../VERIFIABLE-CLAIMS.md#c41), with FIPS
enforcement [C42](../../VERIFIABLE-CLAIMS.md#c42), under ECDSA P-384
[C43](../../VERIFIABLE-CLAIMS.md#c43).

| The kit is simpler than the design | Measured by itself |
| --- | --- |
| The authority and its worker share a machine | Two hosts in two clouds: [C39](../../VERIFIABLE-CLAIMS.md#c39) |
| The standby is in a second region of the same cloud | A standby in another cloud: [C18](../../VERIFIABLE-CLAIMS.md#c18), [C35](../../VERIFIABLE-CLAIMS.md#c35) |
| The bank decides the move | A failover by policy: [C8](../../VERIFIABLE-CLAIMS.md#c8), [C35](../../VERIFIABLE-CLAIMS.md#c35). A lost authority: [C28](../../VERIFIABLE-CLAIMS.md#c28) |

## Threats

The whole table is the [threat model](../security/threat_model.md). A bank asks
about these first:

| Threat | What answers it |
| --- | --- |
| An insider copies the key files off the authority's host | They are sealed to it and do not open elsewhere (VG-023, C24) |
| An insider edits the audit log | Events are signed and chained, and each closed segment is recorded in the next (VG-004, VG-021). An end cut off does not show in the log itself: the bank compares its tip with one recorded elsewhere ([known limits](../../KNOWN_ISSUES.md#load)) |
| A worker is started on another system image | Refused in the handshake where the evidence covers the boot: TDX, Azure, and SEV-SNP under `gcp-sev-snp-vtpm` (VG-002, VG-026). Under `gcp-sev-snp` the chip measures Google's firmware and not the kernel ([C53](../../VERIFIABLE-CLAIMS.md#c53)) |
| The primary is taken over and lies about itself | Its word counts only with its chip's report on it, and its silence starts the move too (ADR 0017; C14, C35). What an intruder can still do there: [known limits](../../KNOWN_ISSUES.md#one-standby) |
| The operator's order is out of date, names another machine or is forged | Refused, with its reason (C22). A valid order for the wrong place is outside what the product can tell |
| The cloud's hypervisor | The chip encrypts the machine's memory, and the other side verifies its report. The maker of the chip is the risk that is left |
| A quantum computer, later | Under `cnsa` a genome's key travels under ML-KEM-1024 with P-384 ([ADR 0029](../adr/0029-kem-suites-and-the-cryptographic-profile.md), C40). Records are signed under ML-DSA-87 where `crypto.signature_suite` names it; the certified module does not have it ([ADR 0031](../adr/0031-the-signature-suite.md)). The rest is risk 6 of the threat model |

## Running it

The [operator's guide](../operator/00_overview.md) has the steps, from the
[first deployment](../operator/09_first_deployment.md) to the
[failover](../operator/07_failover.md), [metrics](../operator/04_observability.md),
[incidents](../operator/03_incident_response.md), the
[recovery after a loss](../operator/runbooks/disaster_recovery.md) and
[upgrades](../operator/08_upgrading.md). Each family of machines, the
[Verifier](../operator/runbooks/delegated-verifier.md) and the
[air gap](../operator/runbooks/air_gap.md) have runbooks. The bank synchronizes
its hosts' clocks to its own source: each daemon stamps its events by the clock
of its host. What else stays with the bank is the last section of
[banking](../compliance/banking.md).
