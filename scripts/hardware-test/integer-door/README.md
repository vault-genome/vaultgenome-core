# integer-door: the same bytes on a CPU and on a GPU

The gate's third door computes the restored model's forward pass in integer
arithmetic, so that a genome gives the same bytes on any CPU or GPU
([ADR 0020](../../../docs/adr/0020-the-integer-door-for-the-lora-worker.md)). The kit
measures that on one machine with an NVIDIA L4 and eight Intel Xeon vCPUs, for two
genomes: one made on the CPU and answered by the GPU, one made on the GPU and answered
by the CPU. The bytes are the same on 16 of 16 prompts at half a billion parameters and
on the 3 of 3 compared at seven billion ([C19](../../../VERIFIABLE-CLAIMS.md#c19)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and a quota of one
  NVIDIA L4 in each of us-central1, us-east1, us-east4, us-west1 and europe-west4, for
  one `g2-standard-8` (8 vCPU, 32 GB, L4 with 24 GB). The kit tries fifteen zones
  there, in up to thirty rounds with a minute after each. It stops at the first region
  without the quota.
- About 20 minutes once a zone has a machine free. An hour of it costs roughly a
  dollar.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/integer-door/run.sh <gcp-project>
```

## What it does

1. `run.sh` builds `acpctl`, packs the worker, boots the machine from the Deep Learning
   VM image and runs [`l4-integer.sh`](l4-integer.sh) on it. The guest installs the
   worker's runtime from the hash-pinned locks and tests that both devices divide
   int64 exactly.
2. Genome A is made on the CPU: Qwen2.5-0.5B-Instruct, fine-tuned in float32, its
   integer references recorded there, sealed and restored. The integer door is
   measured on the CPU and on the L4 against those references. The gate then runs on
   the L4 at zero tolerance, where both float doors must fail and the integer door
   must open, and at the default tolerance on the L4 and on the CPU.
3. Genome B is made on the GPU: Qwen2.5-7B-Instruct, fine-tuned in bfloat16, its
   integer references recorded there, sealed and restored. The integer door is
   measured on the L4 for all 16 fixtures and on the CPU for the first three.
4. The results come back through the run's bucket. The machine and the bucket are
   deleted, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are in
[`runs/integer-door`](https://github.com/vault-genome/evidence/tree/main/runs/integer-door).

| | |
| - | - |
| `a-measure-integer-cpu.json`, `a-measure-integer-cuda.json` | genome A at the integer door on each device: for every fixture whether it is exact, the errors against the float model, the SHA-256 of the output |
| `b-measure-integer-cuda.json`, `b-measure-integer-cpu.json` | the same for genome B |
| `a-gate-cuda-tol0.json`, `a-gate-cuda.json`, `a-gate-cpu.json` | the gate's ladder with every attempt |
| `a-measure-float-cuda.json` | the float door on the L4, for comparison |
| `a-genome.json`, `a-fixtures.json`, `b-genome.json`, `b-fixtures.json` | the public part of each genome: hyper-parameters, losses, prompts, references |
| `divides-exactly.txt`, `torch.txt`, `nvidia-smi.txt`, `pip-freeze.txt`, `system.txt` | the devices and the runtime |
| `inputs.sha256`, `worker.sha256` | the programs, and the door's source as run |
| `steps.txt`, `timeline.txt`, `console.log` | the run's steps and times |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks that
at the integer door each model gives the same bytes on the CPU and on the GPU, on 16
prompts of 16 for genome A and on the 3 compared for genome B; that it still says what
it says in floating point; and that with no tolerance the L4's float doors refuse and
the integer door opens: EXACT.

The adapters never leave the machine, and the record holds no key or token.

## What to know

- The integer model is not the float model. A genome records how close the two are
  (`fixtures.integer.fidelity`): here the top-1 token is the same on every fixture, and
  a logit differs by up to 2.72 at half a billion parameters and 1.32 at seven.
- Byte identity does not say that the right model was computed: a wrong constant gives
  the same wrong bytes on both devices. Only the fidelity shows it, so read both.
- At 7B the integer model takes about a minute to build on either device, from int8
  weights of 7.6 GB. A fixture of 20 tokens then takes about 2 s on eight Xeon vCPUs and
  about 0.5 s on the L4. The door is for the gate, not for serving.
