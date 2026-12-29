# failover-cgpu: a model comes back on a confidential GPU in another cloud

The model trains in a CPU TEE on Google Cloud, is attacked, and goes on running
on an NVIDIA H100 in confidential-computing mode on Azure. The authority releases
its key across the Internet only after it has verified the standby's chip, its
vTPM and its GPU. From the tripwire's alarm to a restored, gated and confirmed
model took 24.99 s ([C18](../../../VERIFIABLE-CLAIMS.md#c18)); the authority's
own evaluation of the GPU's report is [C20](../../../VERIFIABLE-CLAIMS.md#c20).

The design is [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md)
with [ADR 0019](../../../docs/adr/0019-a-confidential-gpu-worker-on-azure.md); the
operator's guides are [Failover](../../../docs/operator/07_failover.md) and
[Azure confidential GPU](../../../docs/operator/runbooks/real-tee-azure-cgpu.md).

## What it needs

- A Google Cloud project with room for two Confidential VMs with AMD SEV-SNP
  (Milan), `n2d-standard-8` and `n2d-standard-4`. The kit tries the zone it was
  given, then others in America and Europe, in rounds until one has room.
- An Azure subscription with quota for one `Standard_NCC40ads_H100_v5` in West
  Europe. It costs about $9 an hour, the most of the run's cost.
- About 25 minutes.
- `gcloud` and `az`, signed in; Go, `python3`, `curl` and an SSH key.

## Run it

```bash
bash scripts/hardware-test/failover-cgpu/run.sh <gcp-project> [gcp-zone] [azure-rg]
```

| | |
| - | - |
| `gcp-zone` | the first zone to try; `us-central1-c` unless given |
| `azure-rg` | the resource group, made if it is not there; `vg-cgpu-weu` unless given |
| `VG_SSH_PUB` | the public key for the standby; `~/.ssh/id_ed25519.pub` unless set |
| `VG_SSH_FROM` | who may reach the standby's port 22, as `<address>/32`; this computer unless set |
| `VG_REUSE_AZURE_VM` | the name of a standby that is there already, to run on it instead of making one. The clean-up leaves it running |
| `VG_KEEP_ON_FAILURE` | keeps the Azure VM of a run that broke off, and prints the command that deletes it with all that was made for it |

## What it does

1. The authority ([`authority.sh`](authority.sh)) makes its escrow key and seals
   it, with its other key files, to its own chip.
2. The standby ([`destination-cgpu.sh`](destination-cgpu.sh)) gets Microsoft's
   onboarding package, checked by SHA-256, and runs `acp-bootstrap` with
   `tee.provider: "azure-cgpu"`. Firewall rules open its port 8443 to the
   authority's address alone and its ssh to this computer's alone; the kit asks
   `api.ipify.org` for this computer's address. The runner carries the standby's
   identity to the authority: endpoint, launch measurement and the digest of its
   vTPM's PCRs.
3. The primary ([`primary.sh`](../gcp-failover/primary.sh) of the failover drill)
   fine-tunes Qwen2.5-0.5B-Instruct. The sentinel seals generation 0, then 1, and
   the runner copies the sealed bundles to the standby.
4. The operator signs a policy that pins the primary's sentinel key and launch
   measurement and the standby, and requires a gate of EQUIVALENT. The authority's
   registry pins the standby's boot as well, and names the AMD bulletins whose fixes
   Azure's hosts do not show
   ([`accept-without.txt`](../../../deploy/azure/accept-without.txt)).
5. The attack: a tripwire is touched and the adapter overwritten. The sentinel
   seals nothing more and signs a compromise report that names generation 1.
6. The authority records `FAILOVER_DECIDED` and opens a handshake to Azure over
   mutual TLS. It verifies the standby's SEV-SNP report to AMD's Genoa root, the
   TPM quote over its nonce, NVIDIA's tokens for the H100 and, itself, the GPU's
   report (`gpu_policy.evaluation: both`). Only then does it release the key.
7. The standby restores the genome, runs the door on the H100 and signs a
   receipt, which the authority confirms on the record.
8. The machines that the run made and the bucket are deleted, also when a step has
   failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/failover-cgpu`](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu).

| | |
| - | - |
| `authority/` | `report.json`: the failover, with its trigger, generation, gate and times. `audit-events.jsonl`, `audit-verify.json`: the log, with what the verifier said of the chip, the vTPM and the GPU. `failover-policy.json`, `verifiers.json`: the signed policy and the pins. `escrow-provision.json`: the sealed escrow key |
| `primary/` | `sentinel.json`: the compromise report under the chip's report. `attack-at.txt` |
| `destination/` | the signed receipt with its Evidence. `destination-identity.json`, `conf-compute.txt`, `gpu.csv`: the standby and its GPU. `acp-bootstrap.log` |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that the primary reported the break-in itself, that the genome's key went only to
the standby of the signed policy, after its chip, its boot and its GPU had been
proven, that the generation the primary sealed last came back there and passed
the gate, and that the audit log verifies and has the steps of the failover in
their order. The record holds no key, seed or credential. NVIDIA's signed tokens stand
in the receipt, and `authority/verifiers.json` is the part of the configuration that
names the verifiers.

## Scope

- The gate is EQUIVALENT, not EXACT: the model is trained on processors in
  float32 and proven on a GPU. Where bytes are the same across processors is
  [`integer-door`](../integer-door/README.md).
- The digest of the PCRs belongs to one boot. After a restart of the standby,
  take it again with `acp-bootstrap identity`.
- The model has half a billion parameters.
