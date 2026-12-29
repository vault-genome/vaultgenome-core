# gcp-sev-snp/provision-e2e: a deployment stood up by one command

`acpctl provision` makes a whole deployment on a fresh AMD SEV-SNP Confidential
VM: the keys, both daemons' configurations, their identities and pins, and every
key file sealed to the chip. It has taken 10.6 s, and the deployment it wrote
has answered a gate job EXACT
([C37](../../../../VERIFIABLE-CLAIMS.md#c37)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-4` Confidential VM (AMD Milan, SEV-SNP), for about 15 minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
scripts/hardware-test/gcp-sev-snp/provision-e2e/run.sh <project> [zone]
```

The zone is `us-central1-c` unless given.

## What it does

1. Builds the binaries, boots the VM and installs the worker's pinned Python
   packages.
2. Runs `acpctl provision` with `--provider auto`. The command makes the keys
   with the release's `acp-keygen`, writes both configurations for the family
   that configfs-tsm names, fetches the Milan chain from AMD KDS and checks it
   against the pinned roots, reads each daemon's identity from the chip and pins
   it on the other side, keeps the operator's token and the audit public key
   under `operator/`, and seals the eight key files to the chip's derived key.
3. Fine-tunes a small genome with `vg_genome` and seals it into the genome
   directory of that deployment.
4. Starts both daemons on what the command wrote and sends one gate job over the
   Return Path.
5. Stops them and verifies the audit log with the key under `operator/`.
6. Deletes the VM and the bucket, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/provision-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/provision-e2e).

| | |
| - | - |
| `steps.txt`, `timeline.txt` | each step's exit code, the verdict and the times |
| `provision.out`, `provision.json` | what the command printed and recorded: no secret |
| `sagvd-identity.json`, `acp-compute-identity.json`, `sagvd.json`, `acp-compute.json` | the identities, and the configurations, which name paths only |
| `sealed-files.txt` | each key file's sealer and size |
| `job.json`, `audit-verify.json`, `audit-events.jsonl`, `audit-public-key.pem` | the job, the audit log and the key it verifies under |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the daemons were started with the configurations the command wrote,
that each proved the measurement the command had pinned on the other side, that
the job was EXACT, and that the audit log verifies under the key the command
kept for the operator.

## Scope

Both daemons share one host, so each pins the measurement of the same machine.
A deployment on two hosts is stood up by
[`provision-two-hosts`](../../provision-two-hosts/README.md).
