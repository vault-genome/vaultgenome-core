# azure-deploy: the one-button deployment on Azure, and its restart

[`deploy/azure`](../../../deploy/azure/README.md) sets up a deployment on an
Azure Confidential VM (AMD SEV-SNP) from the signed release and leaves it
running. This kit runs that button as a newcomer would, in a resource group of
its own. Then it restarts the VM and shows that the deployment comes back by
itself.

## What it needs

- `az`, signed in to a subscription with quota for one `Standard_DC4as_v5`, and for
  two when the first host is refused
- `cosign`, `slsa-verifier`, `curl`, `git`, `python3`, `ssh` and `scp`
- about 15 minutes

## Run it

```bash
scripts/hardware-test/azure-deploy/run.sh [tag] [location]
```

The defaults are the release this checkout is tagged as, or else the latest, and
`westeurope`. A run stops before it spends anything if `azuredeploy.json` is not
what `guest.sh` makes (`make-template.sh --check`).

## What it does

1. `deploy.sh` verifies the release and deploys the VM, whose ssh is open to your
   address alone; it asks `api.ipify.org` for it. The guest verifies the
   release again and reboots once, so that the key files are sealed on a settled
   boot. It provisions the deployment, starts both daemons as services, has a
   first job come back EXACT and verifies the audit log.
2. The VM is restarted: a power cycle at the hypervisor. Both services come back
   on their own, the vTPM opens the sealed key files again, and the worker's
   session opens. Of the vTPM's registers only PCR 10 moves across a restart
   (`after-restart/pcrs-diff.txt`): it holds IMA's log of the files that were
   read, and neither the pin nor the seal is over it.
3. `vg submit` sends a second job over ssh, which must come back EXACT. `vg
   verify` replays the audit log: one chain, longer than before the restart.
4. The resource group is deleted, after a failure too.

The host is Azure's choice. One whose firmware lacks a fix of AMD's that the
template does not name in `acceptWithout` is refused by the verifier, as a
person's deployment would be. The kit then deploys once more, in a second
resource group, and keeps the refusal on the record. A second refusal ends the
run: start it again.

A good run ends with status 0 and names the folder of its record. A run that
fails keeps its files outside the tree, in
`$HOME/.cache/vaultgenome/azure-deploy` unless `VG_E2E_RAW_DIR` names another
folder.

## Evidence files

`evidence/<UTC time>/` holds:

- `deploy.out`: what the person saw, with the summary that begins with `PROVEN`
- `deploy/`: the record `deploy.sh` keeps, with the release's verification
  (`verify/`), the serial console, and the guest's own record (`guest/`)
- `after-restart/`: the services, this boot's journal, the registers before and
  after, the second job, and the audit log with what verified it
- `refused-host.out` and `refused-host-record/`, when a host was refused
- `summary.txt`, `runner.log` and `sha256sums.txt`

Keys, seeds and the API token stay on the VM and end with it.

The runs on record are in
[`runs/azure-deploy`](https://github.com/vault-genome/evidence/tree/main/runs/azure-deploy),
and claim [C57](../../../VERIFIABLE-CLAIMS.md#c57) stands on them.
