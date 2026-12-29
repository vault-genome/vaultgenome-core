# gcp-sev-snp/returnpath-e2e: the Return Path between two daemons on the chip

`sagvd` and `acp-compute`, the shipping binaries, meet on one AMD SEV-SNP
Confidential VM. Both attest with the chip and each pins the other's launch
measurement; the worker restores a fine-tuned model and answers, and the
authority judges the answer and signs the verdict. The kit has shown:

- a worker without the pinned identity refused, and every decision on the
  record before it takes effect
  ([C12](../../../../VERIFIABLE-CLAIMS.md#c12));
- the nine stages of a job, from intake to the audit seal, in 4.48 s
  ([C13](../../../../VERIFIABLE-CLAIMS.md#c13));
- the same on the certified Go Cryptographic Module v1.0.0 with enforcement on
  ([C42](../../../../VERIFIABLE-CLAIMS.md#c42)), with the admitted worker's chip
  and its firmware floor on the record
  ([C46](../../../../VERIFIABLE-CLAIMS.md#c46)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-4` Confidential VM (AMD Milan, SEV-SNP), for about fifteen
  minutes: a few cents.
- `gcloud`, signed in; Go, `git` and `python3`.

## Run it

```bash
scripts/hardware-test/gcp-sev-snp/returnpath-e2e/run.sh <gcp-project> [zone] [profile]
```

| | |
| - | - |
| `zone` | `us-central1-c` unless given |
| `profile` | `general`, `fips` or `cnsa`: `crypto.profile` of `sagvd` ([ADR 0029](../../../../docs/adr/0029-kem-suites-and-the-cryptographic-profile.md)). Unset, the daemon's default applies |
| `VG_FIPS=1` | builds every binary on the certified module (`GOFIPS140=v1.0.0`) and runs every Go process on the guest under `GODEBUG=fips140=only` ([ADR 0030](../../../../docs/adr/0030-the-fips-140-3-build.md)). The profile is then `fips` unless given, and `general` is refused |
| `VG_SEALER=tpm2` | seals the key files with the guest's vTPM. Unset, the chip's derived key seals them |

## What it does

1. Builds the binaries, boots the VM, installs the worker's hash-pinned Python
   packages and fetches the AMD Milan chain, which is checked against the roots
   in the binary.
2. Reads each daemon's launch measurement from the chip and writes it into the
   other's pin. The daemons find their family from the kernel
   (`tee.provider: "auto"`).
3. Seals every key file to this host with `seal-keys`.
4. Fine-tunes a tiny model with `vg_genome` and seals it as a genome.
5. Starts `sagvd` and tries two rogues. A process with the sealed files and no
   chip opens none of them. A worker with the plaintext keys and a simulated TEE
   is refused at the handshake, on the record.
6. Starts the pinned worker and sends one gate job. The worker's report is
   checked up to AMD's root, with the firmware floors of
   [ADR 0033](../../../../docs/adr/0033-the-attack-record-in-the-policy.md).
7. Stops both and verifies the audit log with the published key. The VM and the
   bucket are deleted, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/returnpath-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-e2e).

| | |
| - | - |
| `steps.txt`, `timeline.txt` | each step's exit code, the verdict, the worker's chip and the times |
| `sagvd-identity.json`, `acp-compute-identity.json` | public keys, provider, measurement and the firmware policy |
| `job.json` | the job with every transition and signed artifact, down to the verdict |
| `audit-events.jsonl`, `audit-verify.json`, `audit-public-key.pem` | the audit log, verified, and the key it verifies under |
| `seal-keys-sagvd.json`, `seal-keys-worker.json`, `sealed-files.txt` | which files were sealed and by which sealer |
| `rogue-worker.log`, `rogue-sealed-worker.log` | the two refusals |
| `versions.txt`, `build.txt` | the binaries, and under `VG_FIPS=1` the module they were built on |

The kit prints a line that begins with `PASS: the Return Path on SEV-SNP`, or
with `FAIL:` and the file to read. Keys, tokens and configurations stay on the
VM.

## Scope

- Both daemons run in one guest, so each pins the measurement of the same
  machine. The model is a tiny random Llama.
- The log records the provider, the measurement and the chip's firmware, not the
  report itself. A report that verifies offline is the receipt of
  [`keyrelease-e2e`](../keyrelease-e2e/README.md).
