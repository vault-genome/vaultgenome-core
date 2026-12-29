# gcp-tdx/returnpath-e2e: the Return Path between two daemons on Intel TDX

`sagvd` and `acp-compute`, the shipping binaries, meet on one Google Cloud
Confidential VM with Intel TDX. Both attest with quotes of the Trust Domain and
each pins the other's measurement; the worker restores a fine-tuned model and
answers, and the authority judges the answer and signs the release. A job has
taken 3.37 s from submission to the signed decision, EXACT
([C15](../../../../VERIFIABLE-CLAIMS.md#c15)). On AMD's chips the same flow is
[`gcp-sev-snp/returnpath-e2e`](../../gcp-sev-snp/returnpath-e2e/README.md).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `c3-standard-4` Confidential VM (Intel TDX), for about ten minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
scripts/hardware-test/gcp-tdx/returnpath-e2e/run.sh <gcp-project> [zone]
```

The zone is `us-central1-a` unless given.

## What it does

1. Builds the binaries, boots the VM and installs the worker's hash-pinned Python
   packages.
2. Reads each daemon's measurement and writes it into the other's pin. It is the
   SHA-384 of MRTD and RTMR0..3 together: the firmware and the whole boot, the
   same for every guest of one image on one machine type.
3. Seals every key file with `seal-keys`. The configurations name no sealer, and
   the default takes the guest's vTPM: a Trust Domain has no key of its own
   ([ADR 0025](../../../../docs/adr/0025-any-hardware-rats-roles-not-cloud-adapters.md)).
4. Fine-tunes a tiny model with `vg_genome` and seals it as a genome.
5. Starts `sagvd` and tries two rogues. A process with the sealed files and no
   Trust Domain opens none of them. A worker with the plaintext keys and a
   simulated TEE is refused at the handshake, on the record.
6. Starts the pinned worker and sends one gate job. The quote is checked up to
   Intel's root, with Intel's signed TCB info and QE identity: platform, TDX
   module and QE must be `UpToDate`
   ([ADR 0018](../../../../docs/adr/0018-intel-tdx-on-the-return-path.md)).
7. Stops both and verifies the audit log with the published key. The VM and the
   bucket are deleted, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-tdx/returnpath-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-tdx/returnpath-e2e).

| | |
| - | - |
| `steps.txt` | each step's exit code, the verdict and both measurements, recomputed |
| `sagvd-identity.json`, `acp-compute-identity.json` | public keys, provider and measurement, with the five registers it is made of |
| `job.json` | the job with every transition and signed artifact, down to the decision |
| `audit-events.jsonl`, `audit-verify.json` | the audit log, verified |
| `sealed-files.txt`, `vtpm.txt` | the sealer of each key file, and the vTPM |
| `rogue-worker.log`, `rogue-sealed-worker.log` | the two refusals |
| `pcs-tdx-qe-identity.json` and the TCB info beside it | Intel's documents as both verifiers used them, to check the quotes again offline |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that both daemons proved the measurement of their Trust Domain, that both rogues
were refused, that the job was EXACT, that the audit log verifies and has the
refusal before the release, and that Intel's documents are kept. Keys, tokens and
configurations stay on the VM.

## Scope

Both daemons run in one Trust Domain, so each pins the measurement of the same
machine. The model is a tiny one, built on the guest.
