# failover-region-loss: a server goes dark without a word

The server that trains the model is switched off in the middle of its work, then
deleted with its disk. No tripwire fires and no last message leaves it. The
authority, in another region, has only the silence to go by: its signed policy acts
after 15 s without a heartbeat, and the model comes back on an NVIDIA H100 in
confidential-computing mode in another cloud. From the last heartbeat the
authority saw to the restore confirmed took 26.24 s
([C35](../../../VERIFIABLE-CLAIMS.md#c35)).

The design is [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md)
with [ADR 0019](../../../docs/adr/0019-a-confidential-gpu-worker-on-azure.md); the
operator's guide is [Failover](../../../docs/operator/07_failover.md). To check a
record yourself, read [VERIFY.md](VERIFY.md).

## What it needs

- A Google Cloud project with room for two Confidential VMs with AMD SEV-SNP
  (Milan): `n2d-standard-8` in us-central1 and `n2d-standard-4` in europe-west4.
  The kit tries the zones of each region in rounds until one has room.
- An Azure subscription with quota for one `Standard_NCC40ads_H100_v5` in West
  Europe (`Standard NCCads2023 Family`, 40 vCPUs).
- About 25 minutes and under $5. The H100, about $9 an hour, is most of it.
- `gcloud`, with the right to read the project's audit log, and `az`, both signed
  in; Go, `python3`, `curl` and an SSH key.

## Run it

```bash
bash scripts/hardware-test/failover-region-loss/run.sh <gcp-project> [primary-zone] [azure-rg]
python3 scripts/hardware-test/failover-region-loss/timeline.py scripts/hardware-test/failover-region-loss/evidence/<run>
```

The primary's zone is `us-central1-c` and the resource group `vg-rl-weu` unless
given; the environment variables are those of
[`failover-cgpu`](../failover-cgpu/README.md#run-it). The second command prints
one timeline of the run from its record.

## What it does

| Role | Where | Script |
| - | - | - |
| Primary | Google Cloud, us-central1 | [`primary.sh`](primary.sh) |
| Authority, `sagvd` | Google Cloud, europe-west4 | [`authority.sh`](authority.sh) |
| Standby, `acp-bootstrap` with the door on the H100 | Azure, West Europe | [`destination-cgpu.sh`](../failover-cgpu/destination-cgpu.sh) |
| Bucket with the sealed copies | europe-west4, outside the region that goes dark | |

1. The authority and the standby set themselves up as in `failover-cgpu`. A
   firewall rule opens the standby's ssh to this computer's address alone; the kit
   asks `api.ipify.org` for that address. The primary fine-tunes
   Qwen2.5-0.5B-Instruct; its sentinel seals generation 0 and signs a heartbeat
   every 3 s.
2. The operator signs the policy: the primary's key and launch measurement, the one
   standby, a gate of EQUIVALENT, and a move after 15 s without a heartbeat. A
   compromise report moves nothing.
3. The primary trains on. Generation 1 is sealed and copied to the bucket and the
   standby. Fifteen seconds into generation 2 the primary uploads its record and
   cuts its own power through the kernel's sysrq trigger: no shutdown, no signal
   to the sentinel.
4. The authority sees the heartbeat's number stop rising and counts 15 s on its
   own clock, so no skew between the machines matters. It takes generation 1,
   records `FAILOVER_DECIDED`, verifies the standby's chip, vTPM and GPU, and
   releases the key.
5. The standby restores the genome, gates it on the H100 and signs a receipt,
   which the authority confirms. Generation 2 is lost with the machine.
6. The script waits until Google reports the machine `TERMINATED`, deletes it with
   its disk, asks for it once more, and keeps Google's audit log for it without
   who called and from where.
7. The other machines that the run made and the bucket are deleted, also when a
   step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/failover-region-loss`](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss).

| | |
| - | - |
| `authority/` | `report.json`: the trigger, the genome, the gate and the times. `last-heartbeat.json`: the primary's last word. `failover-policy.json`, `failover-verify.txt`: the signed policy. `xcc-audit.db`, `audit.pem`: the audit log and its key |
| `primary/` | `steps.txt`, `finetune-2.log`: what it was doing when the power went. `sentinel.json` and `finetune-2.json` are empty: neither program ended |
| `destination/` | as in [`failover-cgpu`](../failover-cgpu/README.md#evidence-files) |
| `operator/` | `primary-destroyed-at.txt`: the moment, by the primary's clock. `operator-destroy.txt`: Google's status, the deletion, *was not found*. `gcp-audit-primary.json`: Google's audit log |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that the primary lost its power while it trained, and its last word was that all
is well; that the signed policy lets nothing but silence move the model; that the
genome's key went only to the standby of the signed policy, after its chip, its
boot and its GPU had been proven; that the generation the primary sealed last came
back there and passed the gate; that the dead machine is gone with its disk; and
that the audit log verifies and has the steps of the failover in their order.

## Scope

- One machine goes dark, not a region. Nothing else there is touched.
- The 15 s are the drill's choice, not a recommendation: a short timeout raises
  more false alarms, and silence does not tell a dead server from one cut off
  ([Known limits](../../../KNOWN_ISSUES.md#one-standby)).
- The gate, the pin and the model are as in
  [`failover-cgpu`](../failover-cgpu/README.md#scope).
