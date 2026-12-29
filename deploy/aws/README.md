# One button on AWS

[![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://us-east-2.console.aws.amazon.com/cloudformation/home?region=us-east-2#/stacks/create/review?templateURL=https://s3.us-east-2.amazonaws.com/vaultgenome-deploy/template.json&stackName=vaultgenome)

A Vault Genome deployment on one EC2 instance with AMD SEV-SNP, from the signed
release: installed, proven and left running. The button opens the CloudFormation
console on [`template.json`](template.json). With `aws` signed in on your
computer, the same template goes up by command, and the record of the deployment
comes back to you:

```bash
deploy/aws/deploy.sh                                      # the release this checkout is at, else the latest; --tag v0.16.0 for one
deploy/aws/deploy.sh --region eu-west-1 --type c6a.xlarge
deploy/aws/destroy.sh --region eu-west-1                  # the stack: the instance, its disk, the key pair, the security group
```

It takes about five minutes from the command to the summary, and costs about
USD 0.19 an hour while an `m6a.xlarge` runs in Ohio: the on-demand rate plus AWS's
10 percent for SEV-SNP. AWS offers SEV-SNP on shared tenancy in US East (Ohio) and
Europe (Ireland), on `m6a`, `c6a` and `r6a`.

You need `aws` signed in, `curl`, `git`, `python3`, `ssh` and `scp`. `cosign` and
`slsa-verifier` are taken from PATH, or on Linux x86-64 fetched at pinned hashes.
The account needs EC2 in one of the two regions, the vCPU quota of the instance
type (4 for an `m6a.xlarge`) and the actions in
[`deployer-policy.json`](deployer-policy.json).

The firewall opens ssh to your computer's address alone. To learn that address
`deploy.sh` asks a public service, `checkip.amazonaws.com`. When it cannot be read,
the script stops and asks for `--ssh-from` with an address such as `a.b.c.d/32`. It
never opens port 22 to everybody by itself.

## What it does

| Step | Where |
| - | - |
| Your computer verifies the release: the signed list of checksums under the release workflow's identity for the tag (cosign), the five files against the list, their SLSA provenance against the source tag, the tag's signature against the keys pinned on `main` | [`deploy.sh`](deploy.sh) step 2, [`../lib/verify-release.sh`](../lib/verify-release.sh) |
| One stack goes up: a key pair from your public key, a security group, a launch template with `AmdSevSnp` enabled and `guest.sh` as the user data, and one instance of Canonical's current Ubuntu 24.04 AMI with an encrypted disk of 32 GB. The instance's tags carry the list's SHA-256 and the record's stamp | [`template.json`](template.json), made from `guest.sh` by [`make-template.sh`](make-template.sh) |
| The guest reads the chip's first report through configfs-tsm. It has to be signed by the provider's key, a VLEK (FLAGS.SIGNING_KEY = 1). An instance whose reports a chip's own key signs (a Dedicated Host), or one without SEV-SNP, stops here and says so | [`guest.sh`](guest.sh) |
| The guest verifies the release itself, for the button may be pressed with no computer of yours in the loop: the signed list (cosign at a pinned hash), that it is the one `deploy.sh` verified, and the five files against it | `guest.sh` |
| `acpctl provision --provider auto` finds the family `aws-sev-snp`, fetches the VLEK chain of the product from AMD and verifies it against the pinned roots, pins the launch measurement and the provider's CSP_ID on both sides, and seals every key file with the firmware's derived key | `guest.sh` step 4 |
| A first genome is made and sealed, both daemons start as services, a gate job comes back EXACT over the Return Path, and the audit log verifies under the operator's key | `guest.sh` step 5 |
| The record comes back over ssh, or from the serial console, and the summary begins with `PROVEN`. The guest prints the same block on its serial console | [`deploy.sh`](deploy.sh) steps 5–6 |

## From the console

The button asks for the stack's name, your ssh public key (one line), who may reach
port 22, and the release tag. `0.0.0.0/0` lets anyone with the key reach it; your
own address as `a.b.c.d/32` is tighter. The instance type and the AMI have defaults.

The stack is complete when the instance is up. The guest then works for about five
minutes more. Its proof appears in the instance's **Monitor and troubleshoot → Get
system log**, or by `aws ec2 get-console-output --instance-id <id> --latest --output
text`, between `===VG-PROVEN===` and `===VG-PROVEN-END===`. The record is on the
instance under `/var/lib/vaultgenome/record/<stamp>/`. With `aws` signed in,
`deploy.sh --attach --stack <name>` waits for it and brings it to you.

The CloudFormation console takes a template from S3 only, so the button reads it
from a bucket. [`publish-template.sh`](publish-template.sh) puts the committed
`template.json` there and checks that the bucket serves it byte for byte. With
`--check` it only checks. A maintainer who publishes needs
[`publisher-policy.json`](publisher-policy.json) as well: the bucket and its
`template*.json` objects, nothing else.

## What you have

| | |
| - | - |
| The services | `sagvd.service` and `acp-compute.service`. Their state is under `/var/lib/vaultgenome`, the deployment under `/etc/vaultgenome` (root, 0700), the programs under `/opt/vaultgenome/bin` |
| Your hand on the host | `vg health`, `status`, `logs`, `submit` and `job`, while the services run. `vg verify`, `audit` and `events` read the audit log: they pause both services for about fifteen seconds and start again what ran ([ADR 0027](../../docs/adr/0027-the-audit-log-in-closed-segments.md)) |
| The identity | On EC2 the report is signed with the key that AMD issues to AWS for the product line and TCB, one certificate across a region's fleet, and CHIP_ID is zero. So the policy pins the provider (`CN=cc-us-east-2.amazonaws.com` for Ohio) and the launch measurement, and no machine. The measurement is AWS's published UEFI for the number of vCPUs, which you [can compute](../../docs/operator/runbooks/real-tee-aws-sev-snp.md) |
| The key files | Sealed with the firmware's derived key. On EC2 that key is the same for every SEV-SNP guest of one launch measurement and guest policy, so the files open again after a stop and start on another host, and would open on any such guest ([known limits](../../KNOWN_ISSUES.md#chips-and-clouds)) |
| The boot | Not pinned: the family has no vTPM, and what starts after AWS's UEFI is in no measurement. Where the boot has to be pinned, take the [Azure](../azure/README.md) button, or [Google Cloud's](../gcp/README.md) on TDX. A single machine is pinned by hand (`sev_snp.chip_ids`) on Google Cloud or Azure |
| One host | Both daemons are on one instance. For two hosts there are three commands of `acpctl provision` ([ADR 0028](../../docs/adr/0028-provisioning-across-two-hosts.md), [C39](../../VERIFIABLE-CLAIMS.md#c39)) |
| The network | Every listener of Vault Genome binds loopback; you reach them over ssh. The instance has a public address for what it fetches (GitHub, Sigstore, PyPI, PyTorch's index, AMD's KDS, Ubuntu's archive) and for ssh. A stop and start gives it a new one (`aws ec2 describe-instances`) |
| What leaves the instance | The record, to the computer that ran `deploy.sh` or onto the serial console, and nothing else. Keys, seeds and the API token stay on the instance and are never printed. The instance has no IAM role, and nothing on the record names the account |

A deployment made before 0.16.0 does not pin the provider yet:
[pin it by hand](../../docs/operator/08_upgrading.md#a-deployment-on-ec2-the-provider-pinned).

## The record

`records/<stamp>/` beside the script holds `deployment.txt`,
`deployment-outputs.json`, `verify/`, `serial-console.txt` and `guest/`, the guest's
own record under its `sha256sums.txt`:

- `guest-cosign.txt` and `checksums-<tag>.txt`, the list as the guest verified it
- `tsm.txt`, `dmi.txt`, and the probe: `probe-report.bin`, the chip's first report,
  and `probe-certs.bin`, the certificate table with the VLEK
- `provision.json`, with both measurements and both CSP_IDs, and the VLEK chain
- the identities, the configurations (paths, no secret) and `sealed-files.txt`
- `chip.txt`, `job.json`, `audit-verify.json`, `audit-events.jsonl` and
  `audit-public-key.pem`
- the units, the daemons' logs and metrics, `steps.txt`, `timeline.txt` and the logs
  of pip

## When the host AWS chose is refused

The verifier holds the chip to every SEV-SNP bulletin of AMD's that prints a value a
report shows ([the table](../../docs/compliance/sev-snp-tcb-floors.md)). A host that
lacks a fix is refused at the handshake, and the guest's record names the bulletins:
`REFUSED by the verifier, not by this deployment: … the report shows no fix for
AMD-SB-… …`. The host is AWS's choice, not the template's. Run
`destroy.sh` and deploy again, and AWS places the instance on another. The hosts on record in
Ohio had SNP firmware 0x1F, microcode 0xE1 and the mitigation vector 0xfef: every
fix the table names.

## Measured

The deployment on EC2, its stop and start on another host and its second job are claim
[C59](../../VERIFIABLE-CLAIMS.md#c59); the family itself is
[C58](../../VERIFIABLE-CLAIMS.md#c58). The kit
[`aws-deploy`](../../scripts/hardware-test/aws-deploy/README.md) repeats it on a stack
of its own.
