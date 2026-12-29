# training-continuity: training goes on after its machine is lost

A model is being trained on one AMD SEV-SNP machine, and the machine is lost. On
another, the last sealed generation comes back under a gate that must be EXACT, and
training goes on from it. What it arrives at is the recipe run in one go, byte for
byte: 7 files of 7 and 240 losses of 240. A machine of Amazon's takes the same
recipe to the same bits ([C61](../../../VERIFIABLE-CLAIMS.md#c61)).

The design is [ADR 0040](../../../docs/adr/0040-a-genome-carries-the-state-training-stood-in.md)
with [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md); the
operator's guide is [Failover](../../../docs/operator/07_failover.md).

## What it needs

- For `run.sh`: a Google Cloud project with the Compute and Storage APIs on and
  room for two `n2d-standard-8` Confidential VMs (AMD Milan, SEV-SNP) in one zone,
  16 N2D vCPUs of its region's quota, for about half an hour; `gcloud`, signed in,
  Go, `git` and `python3`.
- For `aws.sh`: an account that may run EC2 and one `m6a.2xlarge` with AMD SEV-SNP,
  for about half an hour; `aws`, signed in, `git`, `ssh`, `curl`
  and `python3`.
- Under a dollar for each.

## Run it

```bash
bash scripts/hardware-test/training-continuity/run.sh <gcp-project> [zone]
bash scripts/hardware-test/training-continuity/aws.sh [region] [instance-type] [run.sh evidence stamp]
```

The zone is `us-central1-c`, the region `us-east-2` and the instance type
`m6a.2xlarge` unless given. Each script says `RESULT: PASS` or `RESULT: FAIL` after
its checks and deletes what it made on every exit.

## What `run.sh` does

One recipe stands on both machines ([`recipe.sh`](recipe.sh)): Qwen2.5-0.5B-Instruct
at a pinned revision, LoRA of rank 8 on `q_proj` and `v_proj`, 8 threads, float32 on
the CPU, on the hash-pinned runtime.

1. The standby ([`standby.sh`](standby.sh)) sets up the authority, its escrow key
   sealed to its chip, and the destination.
2. The primary ([`primary.sh`](primary.sh)) takes the first 80 steps, and the
   sentinel seals them as generation 0.
3. The operator signs a policy that pins the primary's sentinel key and launch
   measurement and the standby. It acts on 30 s without a heartbeat and on nothing
   else, and requires the gate to be EXACT.
4. The primary goes on from its own genome: `finetune --continue` puts back the
   adapter, the optimizer and the place in the data and takes steps 81 to 160. The
   sentinel seals generation 1. `replay` runs steps 1 to 160 from the base and must
   arrive at the same adapter.
5. On its way to step 240 the primary cuts its own power through the kernel's sysrq
   trigger. `run.sh` sees Google report the machine dead and deletes it. The steps
   after 160 are lost.
6. The authority sees the silence and releases generation 1's key to the standby,
   which restores it, passes the EXACT gate and signs a receipt.
7. On the standby `finetune --continue` takes the restored genome to step 240. It is
   given that number and nothing else.
8. The result is held to the recipe on the standby's own chip: `replay` runs all 240
   steps from the base, the recipe is run there in one go and each file it decides
   is compared, and `acpctl genome gate` judges the continued genome.

## What `aws.sh` does

One EC2 instance ([`aws-guest.sh`](aws-guest.sh)) runs the recipe stopped at steps
80 and 160 and continued to 240, `replay`, and the recipe in one go. It has no
sentinel, authority or failover: it answers for that machine's arithmetic. Given the
stamp of a `run.sh` record in the kit's `evidence/`, it lays its digests beside
Compute Engine's (`beside-compute-engine.txt`): equal ones mean that a genome moved
between the two is continued exactly. The comparison does not decide the result.

The instance's security group opens ssh to this computer's address alone; the script
asks `checkip.amazonaws.com` for that address.

## Evidence files

The kit writes to `evidence/<stamp>/` and `evidence/aws/<stamp>/`, which git leaves
out. The runs kept are in
[`runs/training-continuity`](https://github.com/vault-genome/evidence/tree/main/runs/training-continuity).

| | |
| - | - |
| `runner.log` | every step, and every check with its verdict |
| `operator-destroy.txt` | the primary seen `TERMINATED` in Google's API, then deleted |
| `primary/` | `finetune-0.json`, `finetune-1.json`, `replay-1.json`: the two generations, and the second against the recipe. `generation-1.sha256`: its files. `finetune-2.log`: the steps being taken when the power went |
| `standby/` | `report.json`, `failover-policy.json`: the failover. `restored.sha256`: what came back. `continue.json`, `replay.json`, `whole.json`, `compare.txt`, `gate-continued.json`: training gone on, and held to the recipe |

The record holds digests only: no adapter, optimizer state or key.

## Scope

- The script starts the training on the standby here. A standby that goes on by
  itself is [`closed-turn`](../closed-turn/README.md).
- The machines are AMD's Milan in both clouds (EPYC 7B13 and EPYC 7R13). Where a
  processor's kernels differ in the last bits the gate says EQUIVALENT, and `replay`
  there says how far the continued genome is from the recipe
  ([Known limits](../../../KNOWN_ISSUES.md#models)).
