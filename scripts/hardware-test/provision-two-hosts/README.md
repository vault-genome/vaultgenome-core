# provision-two-hosts: a deployment on two hosts, in two clouds

The three commands of `acpctl provision` for two hosts
([ADR 0028](../../../docs/adr/0028-provisioning-across-two-hosts.md)) set up an
authority on an AMD SEV-SNP guest of Google Cloud (Milan) and a worker on a
Confidential VM of Azure (Genoa). The worker is admitted over the Internet and
a gate job comes back EXACT.

## What it needs

- `gcloud` and `az`, both logged in, and Go, `python3`, `curl` and `ssh` on the
  computer the kit is run from.
- In Google Cloud, a project with the network `default` and quota for one
  `n2d-standard-4` with SEV-SNP.
- In Azure, quota for one `Standard_DC4as_v5`. The resource group is created if
  it is not there, and it is not deleted.
- Both machines for about 15 minutes.

## Run it

```bash
scripts/hardware-test/provision-two-hosts/run.sh <gcp-project> [gcp-zone] [azure-rg] [azure-location]
```

The defaults are `us-central1-c`, `vg-p2-weu` and `westeurope`.

| Variable | What it sets |
| --- | --- |
| `VG_SIZE` | the worker's size, `Standard_DC4as_v5` unless set |
| `VG_SSH_PUB` | the public key for the worker, `~/.ssh/id_ed25519.pub` unless set; its private half is beside it |
| `VG_SSH_FROM` | who may reach the worker's port 22, as `<address>/32`: this computer unless set |
| `VG_WORKER_PRODUCT`, `VG_AUTHORITY_PRODUCT` | the AMD products whose certificate chains each side takes for the other: `genoa` and `milan` |
| `VG_KEEP_ON_FAILURE` | when set, a run that failed leaves its machines, its firewall rule and its bucket for a look |

## What it does

1. `run.sh` builds the programs and creates a private bucket and both machines.
   Firewall rules open the authority's port 9443 to the worker's address only, and
   the worker's ssh to this computer's only; the kit asks `api.ipify.org` for this
   computer's address.
2. On the authority (`authority.sh`, its startup script) `acpctl provision
   authority` makes the keys, writes `sagvd.json` for an `azure-sev-snp` worker,
   seals the authority's key files to its chip and writes the worker's bundle.
   The AMD bulletins whose fixes Azure's hosts do not show are accepted by name,
   from `deploy/azure/accept-without.txt`. A small model is fine-tuned and sealed.
3. `run.sh` carries the bundle to the worker, by the bucket and over ssh. It is
   deleted wherever it has been.
4. On the worker (`worker.sh`, over ssh) `acpctl provision join` writes
   `acp-compute.json` for the authority the bundle names, reads the worker's
   identity from the vTPM's report and seals the worker's key files to the vTPM.
   It reads that report with `tpm2_nvread`: the script installs `tpm2-tools`
   first.
5. The identity goes back the same way. `acpctl provision pin-worker` pins the
   worker's measurement and its boot.
6. `acp-compute` dials the authority across the Internet under mutual TLS, the
   gate job runs, and the audit log is verified under the key the authority kept
   for the operator.
7. Everything the run created is deleted, after a failure too, unless
   `VG_KEEP_ON_FAILURE` is set.

A good run prints
`OK: three commands across two clouds, a gate job EXACT, the audit log verified`,
and only when each of the three commands succeeded, the verdict is EXACT and
`acpctl audit verify` accepts the log.

## Evidence files

`evidence/<UTC time>/` holds, in `authority/` and `worker/`:

- `steps.txt`, the output of each command, the logs and the metrics
- `provision.json` in its three phases, `awaiting-worker`, `joined` and
  `complete`, with both identities and both configurations
- the bundle's manifest and listing: names and hashes, no bytes
- the job with its verdict, and the audit log with what verified it

Beside them are `timeline.txt`, `machines.txt`, `runner.log` and
`sha256sums.txt`. No key, seed or token is in the record.

The runs on record are in
[`runs/provision-two-hosts`](https://github.com/vault-genome/evidence/tree/main/runs/provision-two-hosts).
Claims [C39](../../../VERIFIABLE-CLAIMS.md#c39) and, for the worker's boot,
[C54](../../../VERIFIABLE-CLAIMS.md#c54) stand on them.
