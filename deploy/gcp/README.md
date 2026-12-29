# One button on Google Cloud

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/vault-genome/vaultgenome-core&cloudshell_git_branch=main&cloudshell_workspace=deploy/gcp&cloudshell_tutorial=tutorial.md)

A Vault Genome deployment on one Compute Engine Confidential VM, on AMD SEV-SNP or
Intel TDX, from the signed release: installed, proven and left running. The button
opens Cloud Shell on this directory with [`tutorial.md`](tutorial.md) beside it, and
the tutorial runs `deploy.sh`. With `gcloud` signed in on your computer, the same:

```bash
deploy/gcp/deploy.sh --project <id>                 # the release this checkout is at, else the latest, on AMD SEV-SNP; --tag v0.17.0 for one
deploy/gcp/deploy.sh --project <id> --platform tdx  # the same on an Intel TDX Trust Domain
deploy/gcp/destroy.sh --project <id>                # the VM, and nothing else
```

Cloud Shell asks before it opens a repository that is not Google's. With **Trust
repo** ticked it opens in your own Cloud Shell: the first `gcloud` request asks you to
authorize it, and the record stays in your home directory. Unticked, the session is
temporary and `gcloud auth login` comes first; `deploy.sh` says so and stops until
then.

| `--platform` | The machine | What the hardware measures | How the key files are sealed | Costs about |
| - | - | - | - | - |
| `sev-snp` (default) | `n2d-standard-4`, AMD Milan | the launch measurement: Google's firmware for this number of vCPUs ([C53](../../VERIFIABLE-CLAIMS.md#c53)) | to the chip's derived key: this chip, this firmware, this guest policy ([ADR 0023](../../docs/adr/0023-the-daemons-key-files-sealed-to-the-host.md)) | USD 0.20 an hour |
| `tdx` | `c3-standard-4`, Intel TDX | MRTD and RTMR0–3: the firmware, its configuration, the kernel, initrd and command line, in the hardware's own registers ([ADR 0018](../../docs/adr/0018-intel-tdx-on-the-return-path.md)) | to the guest's vTPM under this boot's PCRs ([ADR 0022](../../docs/adr/0022-the-escrow-key-sealed-to-the-vtpm.md)). The guest reboots once before it provisions, because the image's first boot grows its root partition and moves a PCR | USD 0.25 an hour |

From the command to the summary it takes about four minutes on SEV-SNP and a minute
more on TDX, for the reboot.

You need `gcloud` signed in, `curl`, `git` and `python3`. `cosign` and `slsa-verifier`
are taken from PATH; Cloud Shell has neither, and on Linux x86-64 `deploy.sh` fetches
cosign 2.6.5 and slsa-verifier 2.7.1 at hashes pinned in the script. The project needs
the Compute Engine API, which the script turns on, and room for the machine in a zone
of `us-central1`: the script tries `-c`, `-b`, `-a` and `-f` in turn, or the one zone
that `--zone` names. The machine goes into the project's network `default`; in a project
without one, name a subnet with `--subnet`.

## What it does

| Step | Where |
| - | - |
| The release is verified before any of it runs: the signed list of checksums under the release workflow's identity for the tag (cosign), the five files against the list, their SLSA provenance against the source tag (slsa-verifier), the tag's signature against the keys pinned on `main` | [`deploy.sh`](deploy.sh) §2, `records/<stamp>/verify/` |
| One Confidential VM is created: Ubuntu 24.04, 20 GB, the verified list in its metadata | [`deploy.sh`](deploy.sh) §4 |
| The guest fetches the release and runs only what is on the list. It installs the worker's runtime from the hash-pinned locks | [`guest.sh`](guest.sh) |
| `acpctl provision` makes the keys and both configurations, fetches the AMD chain from KDS on SEV-SNP, reads each daemon's identity from the chip and pins it on the other side, and seals every key file | `guest.sh` |
| A first genome is made and sealed, both daemons start as systemd services, a gate job comes back EXACT over the Return Path, and the audit log verifies under the operator's key | `guest.sh`, `records/<stamp>/guest/` |
| The record comes back over the serial console, and the summary begins with `PROVEN`. Each of its lines is from a file of the record | [`deploy.sh`](deploy.sh) §6 |

## What you have

| | |
| - | - |
| The services | `sagvd.service` and `acp-compute.service`, which systemd restarts. Their state is under `/var/lib/vaultgenome`, the deployment under `/etc/vaultgenome` (root, 0700), the programs under `/opt/vaultgenome/bin` |
| Your hand on the host | `vg health`, `status`, `logs`, `submit` and `job`, while the services run. `vg verify`, `audit` and `events` read the audit log, whose open segment is the authority's while it runs: they pause both services for about fifteen seconds and start again what ran ([ADR 0027](../../docs/adr/0027-the-audit-log-in-closed-segments.md)) |
| The key files on SEV-SNP | Sealed to this chip, Google's firmware and the guest policy. A stop and start that puts the VM on another host does not open them. `--sealer tpm2` seals to the instance's vTPM instead ([ADR 0025](../../docs/adr/0025-any-hardware-rats-roles-not-cloud-adapters.md)) |
| The key files on TDX | Sealed to the vTPM under this boot's PCRs. A reboot of the same image opens them; a new kernel does not, so the VM's own upgrades pass the kernel and the boot loader over and go on with the rest. The [runbook](../../docs/operator/runbooks/real-tee-tdx.md) says what a new image means for the pin. systemd extends PCR 11 with the phases of a boot, so the guest seals after `systemd-pcrphase.service` and the daemons start after it too |
| When the key files do not open | The button keeps no other copy of the keys. `destroy.sh`, then `deploy.sh` again, give a new deployment with fresh keys and a new audit chain |
| The boot on SEV-SNP | Not held: this is the family `gcp-sev-snp`, which knows the chip and its firmware. The family `gcp-sev-snp-vtpm` holds the kernel, initrd and command line too. It is set up by its [runbook](../../docs/operator/runbooks/real-tee-gcp-sev-snp-vtpm.md), once the image's first boot has settled ([ADR 0037](../../docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)) |
| One host | Both daemons attest with the same chip and pin the same measurement. For the authority on one chip and the worker on another, also in another cloud, there are three commands of `acpctl provision` ([first deployment](../../docs/operator/09_first_deployment.md), §3; [ADR 0028](../../docs/adr/0028-provisioning-across-two-hosts.md); [C39](../../VERIFIABLE-CLAIMS.md#c39)) |
| The network | The Return Path, the REST API and the health listeners bind loopback; you reach them over `gcloud compute ssh`. The VM has an external address for what it fetches (GitHub, PyPI, PyTorch's index, Ubuntu's archive, AMD's KDS or Intel's PCS). It stands in the project's network `default`, or in the subnet you name, under that network's firewall rules. The rule `default-allow-ssh`, which Google makes with that network, lets every address reach port 22, where only a key opens. `gcloud compute firewall-rules update default-allow-ssh --source-ranges a.b.c.d/32` narrows it to yours |
| What leaves the VM | The record, over the serial console to the computer that ran `deploy.sh`, and nothing else. Keys, seeds and the API token stay on the VM and are never printed |

## The record

`records/<stamp>/` beside the script holds:

- `deployment.txt`: the project, the instance, the zone, the release
- `verify/`: what `deploy.sh` verified, in `cosign.txt`, `checksums.txt`, `slsa.txt`,
  `tag.txt`, `assets.sha256` and `tools.txt`
- `serial-console.txt`
- `guest/`: the guest's own record under its `sha256sums.txt`, with `provision.json`,
  both identities, both configurations (paths, no secret), `sealed-files.txt`,
  `chip.txt`, `job.json`, `audit-verify.json`, `audit-events.jsonl`,
  `audit-public-key.pem`, the daemons' logs and metrics, `steps.txt`, `timeline.txt`
  and the logs of pip

The guest's part stays on the VM too, under `/var/lib/vaultgenome/record/<stamp>/`.

## Measured

The deployment, a hard reset of the machine and a second job after it are claims
[C55](../../VERIFIABLE-CLAIMS.md#c55) on AMD SEV-SNP and
[C56](../../VERIFIABLE-CLAIMS.md#c56) on Intel TDX. The kit
[`gcp-deploy`](../../scripts/hardware-test/gcp-deploy/README.md) repeats them on a
machine of its own.
