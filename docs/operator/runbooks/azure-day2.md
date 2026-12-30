# Day-2 operations on Azure

What there is for Azure, and what to look at on an Azure VM that runs the
daemons. Disaster recovery is the same on every cloud:
[disaster_recovery.md](disaster_recovery.md).

## What there is

| Way | What it gives |
| --- | --- |
| [`deploy/azure`](../../../deploy/azure/README.md) | one button: a template that stands up one Confidential VM on AMD SEV-SNP from a signed release, with both daemons as `systemd` services |
| `acpctl provision --provider auto` | the same by hand, on one host or two: [real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md) |
| [real-tee-azure-cgpu.md](real-tee-azure-cgpu.md) | a Confidential VM with an H100, set up step by step. `provision` refuses `azure-cgpu`, and `auto` takes such a VM for `azure-sev-snp`, whose evidence says nothing of the GPU |
| [`deploy/compose`](../../../deploy/compose/README.md) | the released container images, signed by digest, on any Linux host |

On a Confidential VM the chip's report and the boot both come from its vTPM.
Azure's hosts show no fix for four of AMD's bulletins, and a deployment there
takes the chip without them by name
([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)).

The daemons write nothing to Azure Storage or Log Analytics and ask Key Vault
for nothing. Intel SGX is not supported. The limits:
[KNOWN_ISSUES.md](../../../KNOWN_ISSUES.md#chips-and-clouds).

## sagvd is alive and ready

The health listener (`health.listen_address`) is apart from the REST API
(`http_api.listen_address`, `127.0.0.1:9080`). It is at `127.0.0.1:9081` where
`acpctl provision` or the button wrote the configuration, and at
`127.0.0.1:9091` where the configuration names no address. On the VM:

```bash
vg health                                  # after the button: both daemons, and their units
curl -fsS http://127.0.0.1:9081/healthz    # ok
curl -fsS http://127.0.0.1:9081/readyz     # ready — once the Return Path listener is bound
```

`/metrics` on the same listener serves Prometheus text. The REST API answers 404
for `/healthz`.

If there is no answer, read what the process, or the container under
`deploy/compose`, said: `journalctl -u sagvd`, or `vg logs`. `sagvd` writes JSON
lines to stderr and to no file; a start that failed is the line
`sagvd: terminated with error`, whose `err` names the cause. Where a listener is
bound beyond loopback, the network security group must let your hosts in, the
REST API needs a bearer token of at least 32 characters, and the Return Path
needs mutual TLS; `sagvd` does not start without the two.

## Workers are connected

`sagvd` logs `sagvd session opened` for each completed handshake, and
`sagvd_sessions_opened_total` rises.

- A worker that cannot connect logs `return-path cycle failed` with a growing
  `backoff_ms`. See that its `vault.address` reaches `sagvd`'s
  `vault.listen_address`, its mutual TLS files, and what each side pins of the
  other's chip.
- One refused with `the report shows no fix for AMD-SB-…` runs under a policy
  that does not name what Azure's hosts lack
  ([deploy/azure](../../../deploy/azure/README.md#the-chip-azure-gives)).
- One refused with `TCB floor: reported TCB snp 0x17 below 0x1b`, or with `the
  report (version 2) does not say which chip it is of`, stands on a host whose
  firmware is too old. `az vm redeploy` moves the VM to another host of its
  zone; where Azure fails to, as it does at the fifth in a row, `az vm
  deallocate` and `az vm start` do it. The vTPM goes with it, and the key files
  open there.
  [Some zones](../../../deploy/azure/README.md#the-chip-azure-gives) have more of
  the newer hosts.

## Logs in Log Analytics

Send `sagvd`'s stderr with an agent of your own; the names of the table and its
columns depend on the agent. Each line is a JSON object with `time`, `level`,
`msg` and, where something failed, `err`. Raise an alert on `level` `ERROR` and
`WARN`; a peer refused, a job failed and a release refused are `WARN`.

Look each line up in [triage_table.md](../triage_table.md).
`sagvd integrity failure on wire`, `sagvd worker signature verification failed`
and `sagvd return-path handshake failed` matter most. What cannot be mended goes
to whoever is on call: [03_incident_response.md](../03_incident_response.md).

## After the first day

- Keys and trust: [disaster_recovery.md](disaster_recovery.md), scenarios 1 and
  2, and [06](../06_cross_cloud_restore.md#rotating-what-you-trust). A change to
  a key file, `workers.registry_path`, a TLS file or the bearer token is read at
  the next start.
- A restart: SIGTERM ends `sagvd` in order and wipes the keys in memory. A job
  that waited or ran is admitted again at the next start where `queue.path` is
  set, as `acpctl provision` sets it; without it the job is lost, and whoever
  sent it sends it again.
- Power cuts in a row (`az vm stop --skip-shutdown`, or a host that fails): the
  third locks the TPM, and the machine starts itself anew for about 23 minutes
  before it is back. Widen the TPM's guard
  ([01](../01_preflight.md#sealing-the-key-files); the button's VM has it so).
  `az vm restart` shuts the system down first and does not count.
- A new kernel, or new firmware of Azure's: the sealed key files open only under
  the boot they were sealed in, so neither daemon starts. Hold the kernel until
  the day you choose ([01](../01_preflight.md#sealing-the-key-files); the button's
  VM holds it). The firmware nobody can hold: a VM that is stopped or moved starts
  on the one its host has. So see before you stop a VM that you have the
  operator's copies. After either, put them in their places, seal them again
  (`sagvd seal-keys`, `acp-compute seal-keys`), and pin each side's new
  `vtpm.pcr_digest_hex` at the other, after new firmware its
  `tee_measurement_hex` too
  ([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)). An escrow key comes
  back with the operator's recovery key
  ([06](../06_cross_cloud_restore.md#escrow-no-key-on-the-sealing-machine)). The button keeps no
  copies: there `destroy.sh` and `deploy.sh` give a new deployment, with fresh
  keys and a new audit chain.
- Another release: [08_upgrading.md](../08_upgrading.md).

## Taking it down

```bash
deploy/azure/destroy.sh --resource-group rg    # the button's VM and its resources, nothing else
```

A Confidential VM made by hand for a capture:
`az group delete -n vg-cvm-rg --yes --no-wait`
([real-tee-sev-snp.md](real-tee-sev-snp.md), "Cleanup").
