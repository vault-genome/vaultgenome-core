# azure-deploy: the one-button deployment on Azure, its power cuts, its stop and its move

[`deploy/azure`](../../../deploy/azure/README.md) sets up a deployment on an
Azure Confidential VM (AMD SEV-SNP) from the signed release and leaves it
running. This kit runs that button as a newcomer would, in a resource group of
its own. Then it cuts the VM's power four times in a row, stops and starts it as
the portal does, moves it to another host, and shows that the deployment comes back
by itself after each.

## What it needs

- `az`, signed in to a subscription with quota for one `Standard_DC4as_v5`
- `cosign`, `slsa-verifier`, `curl`, `git`, `python3`, `ssh` and `scp`
- about 15 minutes, and up to three more for each host that is refused

## Run it

```bash
scripts/hardware-test/azure-deploy/run.sh [tag] [location] [zone]
```

The defaults are the release this checkout is tagged as, or else the latest,
`westeurope`, and the zone that `deploy.sh` chooses. A run stops before it spends
anything if `azuredeploy.json` is not what `guest.sh` makes (`make-template.sh
--check`).

## What it does

1. `deploy.sh` verifies the release and deploys the VM, whose ssh is open to your
   address alone; it asks `api.ipify.org` for it. The guest verifies the
   release again and reboots once, so that the key files are sealed on a settled
   boot. It provisions the deployment, starts both daemons as services, has a
   first job come back EXACT and verifies the audit log.
2. The VM's power is cut four times in a row, with no shutdown before it (`az vm
   stop --skip-shutdown`), and the VM is started again. After each both services
   come back on their own, the vTPM opens the sealed key files again, and the
   worker's session opens. Four, because a TPM takes a start with no shutdown
   before it for a wrong guess at a password, and Azure's locks the keys it guards
   at the third in a row, the system disk's among them: the VM would not start.
   `guest.sh` widens that guard. `after-restart/tpm-<n>.txt` has the TPM's word
   that each was a power cut: nothing shut the system down before this start, or it
   counts one guess more. Of the vTPM's registers only PCR 10 moves
   (`after-restart/pcrs-diff.txt`): it holds IMA's log of the files that were read,
   and neither the pin nor the seal is over it.
3. The VM is stopped as **Stop** in the portal does it (`az vm deallocate`), which
   gives its host back, and started on the host that Azure then chooses in the same
   zone, at times the same. The services come back on their own.
4. The VM is moved to another host as **Redeploy** in the portal does it (`az vm
   redeploy`), which is how `deploy.sh` leaves a host that the verifier refuses. The
   services come back on their own there too. Where the host after the stop or the
   move is such a one, the VM moves on, five times at most each
   (`hosts_refused_after_the_deployment=` in `summary.txt`).
5. `vg submit` sends a second job over ssh, which must come back EXACT. `vg verify`
   replays the audit log: one chain, longer than before, with sessions on two chips
   or more (`chips=` in `summary.txt`). Where the VM left hosts that the verifier
   refused, it may have come back to its first one.
6. The resource group is deleted, after a failure too.

The host is Azure's choice. One whose firmware lacks a fix of AMD's that the template
does not name in `acceptWithout` is refused by the verifier, and `deploy.sh` moves the
VM to another ([the chip Azure gives](../../../deploy/azure/README.md#the-chip-azure-gives)).
`deploy.out` names each refusal, and `summary.txt` counts them. To see the VM move,
name a zone where many hosts have old firmware; the kit
[`azure-hosts`](../azure-hosts/README.md) finds one.

A good run ends with status 0 and names the folder of its record. A run that
fails keeps its files outside the tree, in
`$HOME/.cache/vaultgenome/azure-deploy` unless `VG_E2E_RAW_DIR` names another
folder.

## Evidence files

`evidence/<UTC time>/` holds:

- `deploy.out`: what the person saw, with the summary that begins with `PROVEN`
- `deploy/`: the record `deploy.sh` keeps, with the release's verification
  (`verify/`), the serial console, and the guest's own record (`guest/`)
- `after-restart/`: the services, the last boot's journal, what the TPM counts,
  the registers before and after, the second job, and the audit log with what
  verified it
- `summary.txt`, `runner.log` and `sha256sums.txt`

Keys, seeds and the API token stay on the VM and end with it.

The runs on record are in
[`runs/azure-deploy`](https://github.com/vault-genome/evidence/tree/main/runs/azure-deploy),
and claim [C57](../../../VERIFIABLE-CLAIMS.md#c57) stands on them.
