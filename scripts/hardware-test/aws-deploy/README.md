# aws-deploy: the one-button deployment on AWS, and its move to another host

[`deploy/aws`](../../../deploy/aws/README.md) sets up a deployment on an EC2
instance with AMD SEV-SNP from the signed release and leaves it running. This
kit runs that button as a newcomer would, in a stack of its own. Then it stops
and starts the instance, which on shared tenancy moves it to another host, and
shows that the deployment goes on there by itself.

## What it needs

- `aws`, signed in as an identity that has the actions of
  [`deploy/aws/deployer-policy.json`](../../../deploy/aws/deployer-policy.json)
- `cosign`, `slsa-verifier`, `curl`, `git`, `ssh`, `scp`, and `python3` with `pip`
- GNU gzip first on the PATH: on a Mac, `brew install gzip`
- one `m6a.xlarge` for about 8 minutes, in US East (Ohio) or Europe (Ireland)

## Run it

```bash
scripts/hardware-test/aws-deploy/run.sh [tag] [region] [instance-type] [--published BUCKET]
```

The defaults are the release this checkout is tagged as, or else the latest,
`us-east-2` and `m6a.xlarge`. The kit takes releases from 0.16.0 on. With
`--published BUCKET` it also checks that the template behind the Launch Stack
button is the committed one, byte for byte. A run stops before it spends
anything if `template.json` is not what `guest.sh` makes
(`make-template.sh --check`).

## What it does

1. `deploy.sh` verifies the release and creates the stack. The stack's security
   group opens ssh to this computer's address alone; `deploy.sh` asks
   `checkip.amazonaws.com` for that address. If none comes back, it stops before
   anything is made. The guest verifies the release again, provisions the
   deployment, starts both daemons as services, has a first job come back EXACT and
   verifies the audit log.
2. Each side's configuration must name in `tee.peer.csp_ids` the provider whose
   key signs the other side's reports, as `acpctl provision` writes it.
3. The instance is stopped and started. Both services come back on their own, the
   key files sealed with the firmware's derived key open again, and the worker's
   session opens. The report has a new REPORT_ID, the same VLEK and the same
   launch measurement.
4. `vg submit` sends a second job over ssh, which must come back EXACT. `vg
   verify` replays the audit log: one chain, longer than before the move.
5. AWS's published UEFI is measured here with `sev-snp-measure` for the
   instance's vCPUs. The result must be what the chip reported and both daemons
   pinned. `UEFI_RELEASE` and `UEFI_SHA256` in `run.sh` name the release.
6. The stack is deleted, after a failure too. The record is kept only if it names
   the account nowhere: no ARN, no IAM id, not the twelve digits.

A good run prints `RESULT: PASS` after its checks. A run that fails keeps its files
outside the tree, in `$HOME/.cache/vaultgenome/aws-deploy` unless
`VG_E2E_RAW_DIR` names another folder.

## Evidence files

`evidence/<UTC time>/` holds:

- `deploy.out`: what the person saw, with the summary that begins with `PROVEN`
- `deploy/`: the record `deploy.sh` keeps, with the release's verification
  (`verify/`), the serial console, and the guest's own record (`guest/`)
- `after-move/`: the addresses, the identity before and after (`identity.txt`),
  the services, this boot's journal, the second job, and the audit log with what
  verified it
- `measurement.txt`, `summary.txt`, `stack-deleted.txt`, `runner.log`, and
  `sha256sums.txt`, which is written last and names every other file

Keys, seeds and the API token stay on the instance and end with it.

The runs on record are in
[`runs/aws-deploy`](https://github.com/vault-genome/evidence/tree/main/runs/aws-deploy),
and claim [C59](../../../VERIFIABLE-CLAIMS.md#c59) stands on them.

The key files open on the other host because the derived key is the same for
every EC2 guest of one measurement and guest policy
([Known limits](../../../KNOWN_ISSUES.md#chips-and-clouds)). The same family with
programs built from the tree is the kit [`aws-sev-snp`](../aws-sev-snp/README.md).
The operator's page is the
[runbook](../../../docs/operator/runbooks/real-tee-aws-sev-snp.md).
