# Cross-hardware determinism

When does the same model with the same input give the same bytes on another
machine? This page has the measurements behind
[ADR 0008](../adr/0008-equivalence-gate.md) (the equivalence gate) and
[ADR 0020](../adr/0020-the-integer-door-for-the-lora-worker.md) (the integer
door).

| Computation | Two CPUs | CPU and GPU, or two GPUs |
|---|---|---|
| Integer matrix product | the same bytes | the same bytes |
| Float, one dtype, the same numpy with the same BLAS | the same bytes | – |
| Float, f32 values promoted to f64 on the way | different bytes | – |
| Float, another version of numpy with another BLAS | different bytes | – |
| Float in PyTorch, f32 and f64 | different bytes | different bytes |

So:

- EXACT in floating point is for the runtime that sealed the genome, on the same
  kind of processor. The runtime has to be pinned and checked, because another
  build of the math library changes the bytes.
- Across processors the float result is close and not the same. The gate certifies
  it as EQUIVALENT within the operator's tolerance, or refuses it.
- The integer door gives the same bytes on every processor measured.

## AMD and Intel

One transformer block in numpy (attention, feed-forward and LayerNorm, `d=256`,
`L=64`, seed 42) on two Google Cloud confidential VMs in us-central1: AMD
`EPYC 7B13` (Milan, `n2d`) and Intel `Xeon @ 2.60GHz` (Ice Lake, `n2`). The
weights come from a random generator that does not depend on the architecture. Each
value is the first 20 hex digits of the SHA-256 over the output's little-endian
bytes.

### Matrix product and integers, one thread and four, numpy 1.26.4

| Machine | f32, 1 thread | f32, 4 threads | f64, 1 and 4 threads | integer |
|---|---|---|---|---|
| AMD EPYC 7B13 | `5150816385db30aa6ce4` | `5150816385db30aa6ce4` | `a8e6ff56585a6d3d536b` | `52bee5c0b137cb80875d` |
| Intel Xeon Ice Lake | `5150816385db30aa6ce4` | `5150816385db30aa6ce4` | `a8e6ff56585a6d3d536b` | `52bee5c0b137cb80875d` |

The same bytes on both, whatever the number of threads: the BLAS divides the
output among the threads, and the order of each sum does not change.

### Mixed dtypes: f32 accumulated through f64, numpy 1.26.4

| Machine | f32, mixed | f64 |
|---|---|---|
| AMD EPYC 7B13 | `148a31eab68ff5216a4b` | `28f09d8595c3b56ff4cd` |
| Intel Xeon Ice Lake | `38e6cf5f898a603b776f` | `28f09d8595c3b56ff4cd` |

Pure f64 is the same; the path that promotes f32 to f64 on the way is not. It is
avoided by never mixing dtypes.

### One dtype throughout, f32, numpy 1.26.4

| Machine | f32 as numpy adds | f32 in a fixed order |
|---|---|---|
| AMD EPYC 7B13 | `af3921ae52e2c175b9da` | `8da8af1bc4d7a9bca19d` |
| Intel Xeon Ice Lake | `af3921ae52e2c175b9da` | `8da8af1bc4d7a9bca19d` |

With one dtype f32 is the same on both. The difference above comes from the
promotion, not from f32.

### Two versions of numpy: 1.26.4 (apt, the system's OpenBLAS) and 2.1.0 (pip wheel)

| Machine | 1.26.4, f32 | 1.26.4, f64 | 2.1.0, f32 | 2.1.0, f64 |
|---|---|---|---|---|
| AMD EPYC 7B13 | `af3921ae52e2c175b9da` | `28f09d8595c3b56ff4cd` | `41bb4571bb4c3b4b2d4b` | `64c2bf12d9eb75bad2a0` |
| Intel Xeon Ice Lake | `af3921ae52e2c175b9da` | `28f09d8595c3b56ff4cd` | `73bea2d0987e8ff7b6b6` | `4ed5516693fe8caaaa38` |

Under 1.26.4 the two machines agree. The wheel of 2.1.0 brings another BLAS: its
bytes differ from 1.26.4's on the same machine, and from one machine to the other.

## CPU and GPU

The same block in PyTorch 2.9.1+cu129, on an NVIDIA L4 (Ada, `g2-standard-4`) and a
Tesla T4 (Turing, `n1-standard-4`) in us-central1 and on each machine's CPU, and an
exact int64 matrix product (seed 7).

| Tensor | L4 machine, CPU | L4 | T4 machine, CPU | T4 |
|---|---|---|---|---|
| f32 | `69232401…` | `f1e5275a…` | `f023c348…` | `fbbe3621…` |
| f64 | `f00f0d97…` | `0ae87557…` | `5cc6aeda…` | `0476fdb6…` |
| f32, TF32 on | – | `7c89d15c…` | – | `fbbe3621…` |
| integer product | `dd767e0b…` | `dd767e0b…` | `dd767e0b…` | `dd767e0b…` |

- Float differs across every boundary, in f64 too: CPU to GPU on each machine, L4 to
  T4, and the CPU of one machine to the CPU of the other.
- One GPU repeats itself: the L4's hashes were the same on three machines.
- TF32 changes f32 on the L4 and has to be off for a repeatable result. The T4 has
  none.
- The integer product is the same on all four. torch has no int64 matrix product
  for CUDA, so it is formed from elementwise products and an integer sum.

## On the real model

| What | Result | Record |
|---|---|---|
| A 0.5B model on an Intel Xeon and an NVIDIA L4 in floating point | the two part at the first transformer block, on 16 of 16 prompts | [C6](../../VERIFIABLE-CLAIMS.md#c6), [`gpu-exact`](../../scripts/hardware-test/gpu-exact/README.md) |
| The integer door on the same two devices, a 0.5B and a 7B genome | the same bytes | [C19](../../VERIFIABLE-CLAIMS.md#c19), [`integer-door`](../../scripts/hardware-test/integer-door/README.md) |
| A 7B model in bfloat16 on an L4, restored there | 16 fixtures bit for bit, and the recipe run again gives the same adapter | [C16](../../VERIFIABLE-CLAIMS.md#c16), [`gpu-7b`](../../scripts/hardware-test/gpu-7b/README.md) |
| The same genome on the machine's Intel Xeon | logits 0.125 to 0.5 apart; the top-1 token and 16 greedy tokens the same, 16 of 16 | [`runs/gpu-7b/20260916T043622Z`](https://github.com/vault-genome/evidence/tree/main/runs/gpu-7b/20260916T043622Z) |

In bfloat16 a value between 16 and 32 is exact to 0.125, and one between 32 and 64
to 0.25: the logits are one or two such steps apart. The gate's default tolerance
is made for float32 and refuses that; the integer door needs none
([known limits](../../KNOWN_ISSUES.md#models)). What survives the boundary is the
model's behavior, not its bytes.

## How the tables were made

The probes of the first two sections each ran once, and their scripts are not in
this repository. On each CPU platform (`--min-cpu-platform`) a VM ran the block and
wrote the hashes to its serial console three times; the majority was taken. The
GPU rows are of one script on Google's deep-learning image
(`pytorch-2-9-cu129-ubuntu-2204-nvidia-580`). The kits of the third section can be
run again: each README names the machines, the cost and the time.
