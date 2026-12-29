# gpu-exact: where a CPU and a GPU part in floating point

The kit runs one real model with the same inputs on a CPU and on an NVIDIA GPU, and
asks whether native floating point can give the same bytes on both, and if not, where
the two part. They part at the first transformer block, on 16 of 16 prompts, in float32
and in float64 ([C6](../../../VERIFIABLE-CLAIMS.md#c6)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and a quota of one GPU:
  an NVIDIA L4 (`g2-standard-4`) or, where none is free, a T4 (`n1-standard-4`). The kit
  tries ten zones for an L4, then four for a T4, once each. A run takes about ten
  minutes.
- `gcloud`, signed in, and `python3`.

## Run it

```bash
bash scripts/hardware-test/gpu-exact/run.sh <gcp-project>
```

## What it does

1. `run.sh` packs the worker's fixtures and pinned locks with
   [`exact_probe.py`](exact_probe.py) and boots one machine from the Deep Learning VM
   image. It is not a confidential machine: the probe measures arithmetic, not
   attestation.
2. The probe runs Qwen2.5-0.5B-Instruct over the 16 fixture prompts on the CPU and on
   the GPU, in float32 and in float64, with torch's deterministic kernels and TF32 off.
   For every prompt it keeps the logits of the last position and a hash of every
   layer's hidden state there.
3. It compares the two devices: the largest difference of a logit, whether the top-1
   token and the order of the top 64 agree, and the first layer whose hash differs.
4. It computes the last projection (`lm_head`) in integers, from the same quantized
   input on both devices, and compares the bytes.
5. The report comes back, and the machine and the bucket are deleted, also when a step
   has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are in
[`runs/gpu-exact`](https://github.com/vault-genome/evidence/tree/main/runs/gpu-exact).

| | |
| - | - |
| `probe.json` | the measurement |
| `nvidia-smi.txt`, `torch.txt`, `system.txt`, `pip-freeze.txt` | the devices and the runtime |
| `steps.txt`, `console.log` | the run |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks that
in float32 and in float64 the two devices part at the first block of the model on every
prompt, and agree on the tokens all the same, and that the integer projection gives the
same bytes on both.

In `probe.json`:

- `first_divergent_layer` is the first layer that differs, one number for each prompt.
  Layer 0 is the embedding, layer 1 the first transformer block, and -1 means that
  nothing differs.
- `max_abs_err`, `top1_same` and `topk_order_same` say how far apart the logits are
  and whether the tokens agree.
- `max_rel_err` and `max_ulp` are very large in float32. They come from a single logit
  near zero, where a relative error and a distance in ULP explode at a change of sign.
- `int_dot_byte_identical` is the integer projection's answer.

## What it means for the gate

- In native floating point the CPU and the GPU do not give the same bytes, in double
  precision either. The logits differ by up to 1.5e-4 in float32 and 9.5e-6 in float64.
  The difference is there after the first block, so it does not come from adding up over
  the depth: the devices' kernels add in another order and round `exp` and `rsqrt` in
  their own way. EXACT in floating point is for the runtime that sealed the genome: the
  gate's `pinned-replay` door.
- The answers are the same: the top-1 token and the order of the top 64 agree on every
  prompt. The `native-float` door certifies this as EQUIVALENT, with the error measured
  ([ADR 0008](../../../docs/adr/0008-equivalence-gate.md)).
- Integers give the same bytes, for an integer sum does not depend on its order. The
  gate's third door computes the whole model that way, in an arithmetic of its own
  ([ADR 0020](../../../docs/adr/0020-the-integer-door-for-the-lora-worker.md)); the kit
  that measures it is [`integer-door`](../integer-door/README.md).
