# gpu-7b: a 7B model through the genome path on one GPU

Qwen2.5-7B-Instruct is fine-tuned on an NVIDIA L4 in bfloat16, and what the training
made is sealed as a genome of ten megabytes, beside 15 GB of base weights. Restored
from the bundle on the same GPU it is EXACT on 16 of 16 prompts, and its recipe, run
again there, gives the same adapter bit for bit
([C16](../../../VERIFIABLE-CLAIMS.md#c16)). The kit then takes the same genome to the
machine's CPU: the measurement across devices at this size.

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and a quota of one
  NVIDIA L4 in each of us-central1, us-east1, us-east4, us-west1 and europe-west4, for
  one `g2-standard-8` (8 vCPU, 32 GB, L4 with 24 GB). The kit tries fifteen zones
  there, in up to thirty rounds with a minute after each. It stops at the first region
  without the quota.
- About 35 minutes of that machine, under a dollar.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/gpu-7b/run.sh <gcp-project>
```

## What it does

1. `run.sh` builds `acpctl`, packs the worker, boots the machine from the Deep Learning
   VM image and runs [`l4-7b.sh`](l4-7b.sh) on it. The guest installs the worker's
   runtime from the hash-pinned locks and downloads the base model, pinned by revision.
2. `vg_genome` fine-tunes a LoRA adapter of rank 8 on `q_proj,v_proj`, 2,523,136
   parameters, in 160 steps on 16 examples. The recipe records the device and the
   dtype (`--device cuda --dtype bfloat16`), and the genome's manifest pins every file
   of the base by its SHA-256.
3. `acpctl genome seal` makes the bundle, `acpctl genome open` restores it, and
   `acpctl genome verify` holds every restored file to its recorded digest.
4. On the L4, the runtime that sealed it, the genome goes through the gate, is
   measured, and its recipe is replayed.
5. On the CPU of the same machine the genome goes through the gate and is measured
   again, with a greedy continuation of 16 tokens for every fixture.
6. The results come back through the run's bucket. The machine and the bucket are
   deleted, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are in
[`runs/gpu-7b`](https://github.com/vault-genome/evidence/tree/main/runs/gpu-7b).

| | |
| - | - |
| `genome.json`, `fixtures.json` | the public part of the genome: hyper-parameters, losses, prompts, reference logits |
| `seal.json`, `open.json`, `verify.json` | the bundle's size and key ID, the restore, its check |
| `gate-gpu.json`, `measure-gpu.json`, `replay-gpu.json` | the L4: the gate's ladder, the errors, the recipe again |
| `gate-cpu.json`, `measure-cpu.json` | the CPU: the same |
| `finetune.json`, `finetune.log`, `timeline.txt`, `steps.txt`, `console.log` | the training and the run's times |
| `nvidia-smi.txt`, `torch.txt`, `pip-freeze.txt`, `system.txt`, `inputs.sha256` | the devices, the runtime, the programs |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks that
the model is EXACT on the GPU at the first door (`pinned replay`), that its recipe
trains the same adapter there again, and that on the CPU both float doors refuse and
the integer door opens: EXACT, and the same answers word for word.

The adapter never leaves the machine, and the record holds no key.

## What to know

- In bfloat16 a logit between 16 and 32 is exact to 0.125, and one between 32 and 64 to
  0.25. The CPU's logits differ from the GPU's by one or two such steps, up to 0.5, while
  the top-1 token and the greedy continuation are the same on every fixture. That is
  outside the gate's default tolerance, which is made for float32. A tolerance for
  bfloat16 is the operator's to set
  ([known limits](../../../KNOWN_ISSUES.md#models)); the integer door needs none
  ([`integer-door`](../integer-door/README.md)).
- torch warns in `finetune.log` that flash attention's backward pass may not be
  deterministic. The replay measures whether it was: it is, for 16 examples of at most
  64 tokens. A recipe with longer sequences has to show it with a replay of its own.
- The L4 is not a confidential GPU, and nothing here is attested. The attested run of
  this size is [C17](../../../VERIFIABLE-CLAIMS.md#c17).
