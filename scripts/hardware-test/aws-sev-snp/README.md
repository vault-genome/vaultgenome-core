# aws-sev-snp: the reference deployment on Amazon EC2 with AMD SEV-SNP

On EC2 a SEV-SNP report is signed with the provider's key, the VLEK, and not
with the chip's. It names no chip, and the VLEK comes in the certificate table
beside it ([ADR 0038](../../../docs/adr/0038-ec2-sev-snp-under-a-vlek.md)). This
kit sets up a deployment of the family `aws-sev-snp` with one command, has a
gate job come back EXACT on it, and holds the chip's launch measurement to the
firmware AWS publishes.

## What it needs

- `aws`, signed in to an account with EC2 and a default VPC in a region that
  offers SEV-SNP: US East (Ohio) or Europe (Ireland), on `m6a`, `c6a` or `r6a`
- Go, `git`, `ssh`, `curl`, and `python3` with `pip` for `sev-snp-measure`
- one `m6a.xlarge` for about 4 minutes

## Run it

```bash
scripts/hardware-test/aws-sev-snp/run.sh [region] [instance-type]
```

The defaults are `us-east-2` and `m6a.xlarge` (AMD Milan, 4 vCPUs).

## What it does

1. `run.sh` builds the programs and starts one instance from Canonical's current
   Ubuntu 24.04 image, with a key pair and a security group made for the run. The
   group opens ssh to this computer's address alone; the kit asks
   `checkip.amazonaws.com` for that address. `guest.sh` runs on the instance as root.
2. The first report is read through configfs-tsm: it must be signed by a VLEK
   and name no chip. The worker's runtime is installed from the hash-pinned
   locks.
3. `acpctl provision --provider auto --fetch-amd-chain milan` resolves the
   family to `aws-sev-snp` from the host. It takes the VLEK's chain from AMD's
   key service and holds it to the pinned root, and pins on each side the other
   side's measurement and AWS's `csp_id`. The eight key files are sealed with the
   firmware's derived key.
4. A LoRA adapter is trained on a tiny base model, and the genome is sealed.
5. Both daemons start on what `provision` wrote. The session opens on the report
   with the VLEK beside it, the gate job must come back EXACT, and the audit log
   is verified with the key kept for the operator. The admission's record is read
   back: the signing key, the REPORT_ID, the VLEK's provider and validity, the
   TCB beside AMD's floors.
6. On the computer the kit runs on, AWS's published UEFI is measured with
   `sev-snp-measure` for the instance's vCPUs. The result must be what the chip
   reported. `UEFI_RELEASE` and `UEFI_SHA256` in `run.sh` name the release.
7. The instance, the key pair and the security group are deleted, after a failure
   too.

`run.sh` says `RESULT: PASS` or `RESULT: FAIL` after its checks.

## Evidence files

`evidence/<UTC time>/` holds:

- `guest/`: the first report with its certificate table, `provision.json`, the
  VLEK's chain, both identities and configurations, the shapes of the sealed
  files, the job, `chip.txt`, the audit log with what verified it, the logs and
  the metrics
- `guest.out`, `measurement.txt`, `instance.json`, `binaries.sha256`,
  `code-rev.txt`, `runner.log`, `vm-deleted.txt`, and `sha256sums.txt`, which is
  written last and names every other file

Keys, seeds and the API token stay on the instance and end with it. The instance
has no IAM role, and nothing on the record names the account.

The records are in
[`runs/aws-sev-snp`](https://github.com/vault-genome/evidence/tree/main/runs/aws-sev-snp),
with [a capture of three instances](https://github.com/vault-genome/evidence/blob/main/runs/aws-sev-snp/capture/20261029T155800Z/CAPTURE.md):
their reports, their VLEK, and the derived keys across a reboot and two stops
and starts. Claim [C58](../../../VERIFIABLE-CLAIMS.md#c58) stands on them. For an
operator there is the
[runbook](../../../docs/operator/runbooks/real-tee-aws-sev-snp.md), and what the
family cannot pin is in
[Known limits](../../../KNOWN_ISSUES.md#chips-and-clouds).
