# Day-2 Operations Runbook — Azure

What this repository has for Azure, and what to look at on an Azure VM that
runs the daemons, on the first day and after it.

Disaster recovery is the same on every cloud:
[disaster_recovery.md](disaster_recovery.md).

---

## What there is for Azure

- **One button.** [`deploy/azure`](../../../deploy/azure/README.md) is a
  template that stands up one Confidential VM on AMD SEV-SNP from a signed
  release, and leaves `sagvd` and `acp-compute` running on it as `systemd`
  services.
- **By hand, on one host or two.** `acpctl provision --provider auto` on a
  Confidential VM: [real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md). One
  with an H100 is set up step by step by its own runbook,
  [real-tee-azure-cgpu.md](real-tee-azure-cgpu.md): `provision` refuses
  `azure-cgpu`, and `auto` takes such a VM for `azure-sev-snp`, whose evidence
  says nothing of the GPU. On both the chip's report and the boot come from the
  VM's vTPM.
- **Container images.** `deploy/compose/` runs the released images, signed by
  digest, on any Linux host ([README](../../../deploy/compose/README.md)).
- **What there is not.** The daemons write nothing to Azure Storage or Log
  Analytics and ask Key Vault for nothing. Intel SGX is not among the families
  they take: its adapter here is scaffolding, and `scripts/hardware-test/azure-sgx`
  is a kit of captures made in debug mode (KNOWN_ISSUES 1 and 8).
- **AMD's bulletins.** Azure's hosts show no fix for four of those of
  10 November 2026. A deployment there takes the chip without them by name
  ([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)).

---

## The first day

### 1. sagvd is alive and ready

The health listener (`health.listen_address`) is apart from the REST API
(`http_api.listen_address`, `127.0.0.1:9080`). It is at `127.0.0.1:9081` where
`acpctl provision` wrote the configuration, as the button does, and at
`127.0.0.1:9091` where the configuration names no address. On the VM:

```bash
vg health                                  # after the button: both daemons, and their units
curl -fsS http://127.0.0.1:9081/healthz    # ok
curl -fsS http://127.0.0.1:9081/readyz     # ready — once the Return Path listener is bound
```

Both addresses answer in plain text; `/metrics` on the same listener serves
Prometheus text. The REST API answers 404 for `/healthz`.

If there is no answer:

- See that the process runs, or the container under `deploy/compose`, and read
  what it said (`journalctl -u sagvd`, or `vg logs`). `sagvd` writes JSON lines
  to stderr and to no file. A start that failed is the line `sagvd: terminated
  with error`, whose `err` names the cause.
- Where you bound a listener beyond loopback, see that the network security
  group lets your monitoring and operator hosts in. Beyond loopback the REST API
  needs a bearer token of at least 32 characters and the Return Path needs mutual
  TLS; `sagvd` does not start otherwise.

### 2. Workers are connected

- `sagvd` logs `sagvd session opened` for every handshake of the Return Path
  that was completed, and `sagvd_sessions_opened_total` rises.
- A worker that cannot connect logs `return-path cycle failed` with a growing
  `backoff_ms`. See that its `vault.address` reaches `sagvd`'s
  `vault.listen_address` (the network security group), its mutual TLS files, and
  what each side pins of the other's chip.
- One that is refused with `the report shows no fix for AMD-SB-…` runs under a
  policy that does not name what Azure's hosts lack
  ([deploy/azure](../../../deploy/azure/README.md)).
- One that is refused with `the report (version 2) does not say which chip it is
  of` stands on a host whose firmware is too old to be judged. Make the VM anew:
  Azure places it on another host.

### 3. Logs in Log Analytics, if you send them there

Send `sagvd`'s stderr with an agent of your own. Each line is a JSON object with
`time`, `level`, `msg` and, where something failed, `err`: raise an alert on
`level` `ERROR` and `WARN` — a peer that was refused, a job that failed and a
release that was refused are `WARN`. How the table and its columns are called
depends on the agent.

---

## After it

- **Keys and trust.** [disaster_recovery.md](disaster_recovery.md), scenarios 1
  and 2, and [06](../06_cross_cloud_restore.md#rotating-what-you-trust). A
  change to a key file, `workers.registry_path`, a TLS file or the bearer token
  is read at the next start.
- **Restarts.** SIGTERM ends `sagvd` in order and wipes the keys it has in
  memory. A job that was waiting or running is admitted again at the next start
  where `queue.path` is set, as `acpctl provision` sets it (ADR 0026). Without
  it such a job is lost, and is submitted again by whoever sent it.
- **A new kernel.** The sealed key files open under the boot they were sealed
  in. After a kernel update and a reboot neither daemon starts: put the
  operator's copies of the key files in their places and seal them again
  (`sagvd seal-keys`, `acp-compute seal-keys`), and pin each side's new
  `vtpm.pcr_digest_hex` at the other
  ([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)). The button keeps no
  such copies: there `destroy.sh` and `deploy.sh` give a new deployment, with
  fresh keys and a new audit chain.
- **Another release.** [08_upgrading.md](../08_upgrading.md).

---

## When something is wrong

1. Read the lines of `ERROR` and `WARN`. The ones that matter most are `sagvd
   integrity failure on wire`, `sagvd worker signature verification failed` and
   `sagvd return-path handshake failed`: [triage_table.md](../triage_table.md).
2. What cannot be mended goes to whoever is on call:
   [03_incident_response.md](../03_incident_response.md).

---

## Taking it down

```bash
deploy/azure/destroy.sh --resource-group rg    # the button's VM and its resources, nothing else
```

- A Confidential VM made by hand for a capture:
  `az group delete -n vg-cvm-rg --yes --no-wait`
  ([real-tee-sev-snp.md](real-tee-sev-snp.md), "Cleanup").
- The SGX kit: `terraform destroy` in `scripts/hardware-test/azure-sgx/terraform/`
  (its README, step 7).

---

_Document history: 2026-09-14 — checked line by line against the code; 2026-12-26 — written anew: the button, the family `azure-sev-snp`, the released images and the queue on disk have come since._
