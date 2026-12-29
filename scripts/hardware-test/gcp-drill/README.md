# gcp-drill: a model sealed on AMD SEV-SNP comes back on a GPU

This kit fine-tunes a real model inside an AMD SEV-SNP Confidential VM, seals
it as a genome, restores it on a machine with an NVIDIA GPU and a processor of
another vendor, and measures how faithfully it came back. It has shown:

- The sealed genome is 2,208,446 bytes where the base model's weights are
  988,097,824: one 447th ([C1](../../../VERIFIABLE-CLAIMS.md#c1)).
- On the runtime it was made on, the genome's recipe trains the same adapter
  again, bit for bit ([C2](../../../VERIFIABLE-CLAIMS.md#c2)).
- The bundle opens byte for byte, and nothing of it is used before it is
  authenticated ([C3](../../../VERIFIABLE-CLAIMS.md#c3)).
- The restored model is EXACT on that runtime and EQUIVALENT on an NVIDIA L4
  and an Intel Xeon, with the same top-1 token and the same 16-token
  continuation for each of 16 fixtures
  ([C4](../../../VERIFIABLE-CLAIMS.md#c4),
  [C5](../../../VERIFIABLE-CLAIMS.md#c5)).

## What it needs

- A Google Cloud project with room for one `n2d-standard-8` Confidential VM
  (AMD Milan, SEV-SNP) and quota for one NVIDIA GPU: an L4 on a
  `g2-standard-4`, or a T4 on an `n1-standard-4`. A run takes about 15
  minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/gcp-drill/run.sh <gcp-project> [cpu-zone]
```

The SEV-SNP machine starts in `us-central1-c` unless a zone is given. The kit
looks for the GPU by itself, zone after zone in five regions of the US and in
`europe-west4`, an L4 before a T4, and asks for it first: with no GPU
anywhere, nothing else is paid for.

## What it does

1. Builds `acpctl` and packs the worker, `workers/genome`.
2. Boots the GPU machine ([`gpu-restore.sh`](gpu-restore.sh)), which prepares
   its runtime while the other one trains.
3. Boots the SEV-SNP machine ([`cvm-train.sh`](cvm-train.sh)). It fine-tunes
   the model, seals the genome, opens it again there, gates it and replays its
   recipe, then hands the bundle and its key on through a private bucket.
4. The GPU machine opens the bundle, checks every file against its sealed
   digest, gates the model on the GPU and on its own CPU, compares its
   answers token by token, and replays the recipe on the GPU.
5. Deletes both VMs and the bucket, also when a step has failed.

Both machines install the worker's runtime from the hash-pinned locks.

## The model

| | |
| - | - |
| Base | `Qwen/Qwen2.5-0.5B-Instruct` @ `7ae5576`. The genome's manifest pins every file by SHA-256; `model.safetensors` is 988,097,824 bytes |
| Fine-tune | LoRA, rank 8, alpha 16, on `q_proj` and `v_proj`: 540,672 parameters. 160 steps, learning rate 3e-4, AdamW, seed 1234, 8 threads, float32, on the 16 examples of `workers/genome/examples/drill-facts.jsonl` |
| Fixtures | 16 prompts, the first 4 critical: the logits of the last position at the reference's top 64 tokens, and the greedy continuation of 16 tokens |

A genome carries the adapter and not only its recipe. The recipe shows where
the adapter came from and replays exactly on the pinned runtime; on other
hardware the float kernels differ in their last bits, and 160 optimizer steps
amplify that.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-drill`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-drill).

| | |
| - | - |
| `source/` | the recipe, the base's manifest and the references (`finetune.json`, `genome.json`, `fixtures.json`); the bundle (`seal.json`) and the genome opened, gated, measured and replayed where it was made (`open-source.json`, `gate-source-cpu.json`, `measure-source-cpu.json`, `replay-source-cpu.json`) |
| `gpu/` | opened and checked (`open-gpu.json`, `verify-gpu.json`); on the GPU (`gate-gpu.json`, `measure-gpu.json`, `replay-gpu.json`); on that machine's CPU (`gate-intel-cpu.json`, `measure-intel-cpu.json`) |
| both | `system.txt`, `pip-freeze.txt`, `steps.txt`, `console.log`; on the GPU machine `nvidia-smi.txt` and `torch.txt` |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the model is EXACT where it was made, and its recipe trains the same
adapter there again; that every file came out of the bundle as it was sealed;
and that on the GPU and on the other vendor's CPU the model passes the gate
and says the same, word for word. How far a training on the GPU ends from the
first one is measured: read `max_rel_l2` in `replay-gpu.json`, the difference
by norm for each tensor. `max_rel_diff` divides by weights near zero and says
nothing.

## Scope

This kit measures fidelity, not key release: the key crosses the bucket, which
is deleted with the VMs, and the GPU machine is not a confidential one. The
release of a genome's key to a machine that proves its chip is measured by
[`keyrelease-e2e`](../gcp-sev-snp/keyrelease-e2e/README.md), and to a
confidential GPU by [`failover-cgpu`](../failover-cgpu/README.md).
