# One button on Azure

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fvault-genome%2Fvaultgenome-core%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)

A Vault Genome deployment on one Azure Confidential VM (AMD SEV-SNP,
`Standard_DC4as_v5`), from the signed release: installed, proven and left running.
The button opens the portal on [`azuredeploy.json`](azuredeploy.json). With `az`
signed in on your computer, the same template goes up by command, and the record of
the deployment comes back to you:

```bash
deploy/azure/deploy.sh                                    # the release this checkout is at, else the latest; --tag v0.17.0 for one
deploy/azure/deploy.sh --resource-group rg --zone 3       # a zone of your choice, or none for Azure's
deploy/azure/deploy.sh --accept-without ''                # a chip that lacks any of AMD's fixes is refused
deploy/azure/destroy.sh --resource-group rg               # the VM and its resources, nothing else
```

It takes about six minutes from the command to the summary, one of them a reboot,
and up to three more for each host that is refused. The VM costs about
USD 0.21 an hour while it runs in West Europe.

You need `az` signed in, `curl`, `git`, `python3`, `ssh` and `scp`. `cosign` and
`slsa-verifier` are taken from PATH, or on Linux x86-64 fetched at pinned hashes. The
subscription needs quota for the `standardDCASv5Family` in the region; the default
of 16 vCPUs is enough.

The firewall opens ssh to your computer's address alone. To learn that address
`deploy.sh` asks a public service, `api.ipify.org`. When it cannot be read, the script
stops and asks for `--ssh-from` with an address such as `a.b.c.d/32`. It never opens
port 22 to everybody by itself.

## What it does

| Step | Where |
| - | - |
| Your computer verifies the release: the signed list of checksums under the release workflow's identity for the tag (cosign), the five files against the list, their SLSA provenance against the source tag (slsa-verifier), the tag's signature against the keys pinned on `main` | [`deploy.sh`](deploy.sh) §2, [`../lib/verify-release.sh`](../lib/verify-release.sh), `records/<stamp>/verify/` |
| One Confidential VM goes up, with secure boot, a vTPM, the OS disk encrypted with the VM guest state, the Ubuntu 24.04 CVM image and `guest.sh` as its cloud-init script. Its tags carry the list's SHA-256 | [`azuredeploy.json`](azuredeploy.json), made from [`guest.sh`](guest.sh) by [`make-template.sh`](make-template.sh) |
| The guest installs `tpm2-tools`, widens the vTPM's guard against guessing, so that power cuts in a row do not lock the OS disk, and reads the chip's product, Milan or Genoa, from the report in the vTPM's HCL report | [`guest.sh`](guest.sh) |
| The guest verifies the release itself, for the button may be pressed with no computer of yours in the loop: the signed list (cosign at a pinned hash), that it is the one `deploy.sh` verified, and the five files against it | `guest.sh`, `guest/guest-cosign.txt`, `guest/checksums-check.txt` |
| The guest installs the worker's runtime from the hash-pinned locks, holds the kernel and the boot loader as they are, and reboots once, so that the key files are sealed on a settled boot | `guest.sh`, `guest/held.txt` |
| `acpctl provision --provider auto` finds the family `azure-sev-snp`, fetches the AMD chain from KDS, pins both launch measurements and both boots, and seals every key file to the vTPM | `guest.sh` |
| A first genome is made and sealed, both daemons start as services, a gate job comes back EXACT, and the audit log verifies | `guest.sh`, `records/<stamp>/guest/` |
| The record comes back over ssh, or from the serial console, and the summary begins with `PROVEN`. The guest prints the same block on its serial console, for the portal's boot diagnostics | [`deploy.sh`](deploy.sh) §5–6 |

## From the portal

The button asks for a resource group, a region with the DCasv5 series, your ssh public
key and the release tag. `*` for `sshSourcePrefix` lets anyone with the key reach
port 22; your own address as `a.b.c.d/32` is tighter.

In West Europe give it the `zone` that is the datacenter `westeurope-az1`, where [the
verifier takes](#the-chip-azure-gives) most hosts. Every subscription numbers the zones
its own way. This prints the number, in the portal's Cloud Shell too:

```bash
az account list-locations -o tsv --query \
  "[?name=='westeurope'].availabilityZoneMappings[] | [?physicalZone=='westeurope-az1'].logicalZone"
```

When the portal says that the deployment is done, the VM still works for about five
minutes. Its proof appears in the VM's **Boot diagnostics → Serial log**, between
`===VG-PROVEN===` and `===VG-PROVEN-END===`. The record is on the VM under
`/var/lib/vaultgenome/record/<stamp>/`. With `az` signed in, `deploy.sh --attach
--resource-group <rg>` waits for it and brings it to you.

## What you have

| | |
| - | - |
| The services | `sagvd.service` and `acp-compute.service`. Their state is under `/var/lib/vaultgenome`, the deployment under `/etc/vaultgenome` (root, 0700), the programs under `/opt/vaultgenome/bin` |
| Your hand on the host | `vg health`, `status`, `logs`, `submit` and `job`, while the services run. `vg verify`, `audit` and `events` read the audit log: they pause both services for about fifteen seconds and start again what ran ([ADR 0027](../../docs/adr/0027-the-audit-log-in-closed-segments.md)) |
| The identity | The chip's launch measurement covers the paravisor and the firmware Azure measures, and is the same for every VM of the generation. The operating system is in the vTPM's PCRs. The quote records them and the peer pins them ([ADR 0037](../../docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md), [C54](../../VERIFIABLE-CLAIMS.md#c54)) |
| The key files | Sealed to the vTPM under this boot's PCRs. A reboot of the same image opens them; a new kernel does not, so the VM's own upgrades pass the kernel and the boot loader over and go on with the rest. The [runbook](../../docs/operator/runbooks/real-tee-azure-sev-snp.md) says what a new image means for the pin. The button keeps no other copy of the keys: for a newer kernel, or with the VM gone, `destroy.sh` and `deploy.sh` give a new deployment with fresh keys and a new audit chain |
| The order at boot | systemd extends PCR 11 with the phases of a boot, and a file opens only in the phase it was sealed in. So the guest seals after `systemd-pcrphase.service`, and the daemons start after it too |
| One host | Both daemons are on one VM. For two hosts there are three commands of `acpctl provision` ([ADR 0028](../../docs/adr/0028-provisioning-across-two-hosts.md), [C39](../../VERIFIABLE-CLAIMS.md#c39)) |
| The network | Every listener of Vault Genome binds loopback; you reach them over ssh. The VM has a public address for what it fetches (GitHub, Sigstore, PyPI, PyTorch's index, AMD's KDS, Ubuntu's archive) and for ssh |
| What leaves the VM | The record, to the computer that ran `deploy.sh` or onto the serial console, and nothing else. Keys, seeds and the API token stay on the VM and are never printed |

## The record

`records/<stamp>/` beside the script holds `deployment.txt`,
`deployment-outputs.json`, `verify/`, `serial-console.txt` and `guest/`, the guest's
own record under its `sha256sums.txt`:

- `guest-cosign.txt` and `checksums-<tag>.txt`, the list as the guest verified it
- `vtpm.txt`, and `provision.json` with both measurements and both boots
- the identities, the configurations (paths, no secret) and `sealed-files.txt`
- `chip.txt`, `job.json`, `audit-verify.json`, `audit-events.jsonl` and
  `audit-public-key.pem`
- the units, the daemons' logs and metrics, `steps.txt`, `timeline.txt` and the logs
  of pip

## The chip Azure gives

The verifier holds the chip to every SEV-SNP bulletin of AMD's that prints a value a
report shows ([the table](../../docs/compliance/sev-snp-tcb-floors.md)). No host of
Azure's on record shows the fixes of four of them: AMD-SB-3037, AMD-SB-3038,
AMD-SB-3059 and AMD-SB-3061. The template's parameter `acceptWithout` names these
four, so the deployment takes the chip without them and says so: in both
configurations (`tee.peer.sev_snp.accept_without`), in the audit log for every
session it admits, and on the line each daemon logs when a session opens. With the
parameter empty (`deploy.sh --accept-without ''`) such a host is refused. The names
stand in [`accept-without.txt`](accept-without.txt), which the template is made from
and the project's own runs on Azure read. A name goes from there when Azure's hosts
show its fix, and the verifier then holds every chip to it.

A host that lacks any other fix is refused at the handshake. The host is Azure's
choice, and its firmware differs from one datacenter to the next. These are the hosts
that the kit [`azure-hosts`](../../scripts/hardware-test/azure-hosts/README.md) read on
2026-12-30, with what the verifier makes of each under the four names
([record](https://github.com/vault-genome/evidence/tree/main/runs/azure-hosts)):

| Datacenter | Chip | SNP firmware | VMs | The verifier |
| - | - | - | - | - |
| `eastus-az1` | Milan | 0x18 | 3 | refuses it |
| `eastus-az1` | Milan | 0x1c | 1 | refuses it |
| `eastus-az3` | Milan | 0x18 | 4 | refuses it |
| `westeurope-az1` | Genoa | 0x17 | 1 | refuses it |
| `westeurope-az1` | Genoa | 0x1c | 7 | takes it |
| `westeurope-az2` | Genoa | 0x17 | 3 | refuses it |
| `westeurope-az2` | Genoa | 0x1c | 1 | takes it |
| `westeurope-az3` | Genoa | 0x17 | 2 | refuses it |
| `westeurope-az3` | Genoa | 0x1c | 2 | takes it |

So in West Europe `deploy.sh` goes to `westeurope-az1`, unless you name a zone. In
another region run the kit first, and name the zone where most hosts are taken.

Where the host is refused all the same, `deploy.sh` redeploys the VM, which moves it to
another host of the same datacenter, and the guest provisions anew there. It does so
five times at most, and prints each refusal: `the verifier refuses the host that Azure
gave: chip …, … TCB floor: reported TCB snp 0x17 below 0x1b`. Azure redeploys a VM four
times in a row and fails at the fifth; the VM is stopped and started then, which gives
its host back too. In the portal a person does it: when the serial log says
`===VG-HOST-REFUSED===`, open **Help → Redeploy + reapply** on the VM's page and press
**Redeploy**, and where that fails **Stop** and **Start**.

A VM that is stopped and started later may come up on another host too. The vTPM goes
with it, and its key files open there, as long as that host starts it on the same
firmware of Azure's. On a newer one they do not
([after the first day](../../docs/operator/runbooks/azure-day2.md#after-the-first-day)).

## Measured

The deployment on Azure, its restart and its second job are claim
[C57](../../VERIFIABLE-CLAIMS.md#c57). The kit
[`azure-deploy`](../../scripts/hardware-test/azure-deploy/README.md) repeats it in a
resource group of its own.
