# vg_genome, the model side of a genome

`vg_genome` fine-tunes a model so that the same recipe gives the same weights, and
writes the genome: what it takes to bring the fine-tune back, to prove that it came back
right, and to train on. From a restored genome it answers the equivalence gate, and the
people who use the model.

| In the genome's directory | What it is |
|---|---|
| `genome.json` | the base model's manifest, the adapter, the recipe, the training, the fixtures, the runtime |
| `adapter/` | the LoRA delta in the PEFT layout, on `q_proj,v_proj` by default. Secret |
| `state/` | what training goes on from: the optimizer, the place in the data, the random generators. Secret |
| `fixtures.json` | the reference outputs of the fine-tuned model |
| `data/train.jsonl` | the training data, so that the recipe can be run again |

- The base model is named by the SHA-256 of every file it loads from. Its weights are
  public and can come from anywhere; a base whose files do not hash to the manifest is
  refused.
- The recipe holds the data's digest, the hyper-parameters, the seed, the thread count,
  the device and the dtype the base computed in, and the loss of every step. `replay`
  runs it again and compares the adapter.
- A fixture is one prompt with the model's logits at its last position, for the `top-k`
  tokens of the reference model, and its greedy continuation, recorded on the device
  that trained.

`acpctl genome seal` encrypts the whole directory. The base model does not travel.

## Install

The package on PyPI brings this runtime and the command `vg-genome`, which is
`python -m vg_genome`. Its wheel is a file of the release too, signed like the programs.

```bash
pip install "vaultgenome[genome]"
```

From a checkout, in this folder:

```bash
pip install --index-url https://download.pytorch.org/whl/cpu torch==2.14.1  # CPU; or the CUDA wheel
pip install -r requirements.txt
export PYTHONPATH=$PWD
```

## Commands

```bash
# train on the CPU in float32, the default
python -m vg_genome finetune --base BASE_DIR --base-name Qwen/Qwen2.5-0.5B-Instruct \
    --data examples/drill-facts.jsonl --prompts examples/drill-prompts.json --out genome/

# a 7B base on a GPU with 24 GB; the adapter is float32 all the same
python -m vg_genome finetune --base BASE_7B --base-name Qwen/Qwen2.5-7B-Instruct \
    --data examples/drill-facts.jsonl --prompts examples/drill-prompts.json --out genome-7b/ \
    --device cuda --dtype bfloat16

# go on from genome/ until 120 steps in all are taken
python -m vg_genome finetune --continue genome/ --base BASE_DIR --steps 120 --out genome-2/

# run the recipe again: is it the same adapter?
python -m vg_genome replay --genome genome/ --base BASE_DIR

# does the restored model say the same, token for token, and how far are its logits?
python -m vg_genome measure --genome genome/ --base BASE_DIR --device cuda

# are these the base model's files?
python -m vg_genome verify-base --genome genome/ --base BASE_DIR

# one answer, or a listener
python -m vg_genome answer --genome genome/ --base BASE_DIR --prompt "..."
python -m vg_genome answer --genome genome/ --base BASE_DIR --listen 127.0.0.1:8090
```

`--help` after a command lists its flags with their defaults. `--dtype` on `replay`,
`door` and `measure` overrides the recipe's: that is a measurement, not the pinned
runtime.

## The door and the gate

`door` recomputes the fixtures of a restored genome, and the gate judges the answers:

```bash
acpctl genome seal --content-dir genome/ --output gen-1.genome --key-out gen-1.key
acpctl genome open --bundle gen-1.genome --key-file gen-1.key --target restored/
acpctl genome gate --genome restored/ -- python -m vg_genome door --genome restored/ --base BASE_DIR --device cuda
```

| Door | Opens when |
|---|---|
| `pinned-replay` | the outputs are the references, byte for byte: EXACT |
| `native-float` | they are within the tolerance (`--atol`, `--rtol`): EQUIVALENT |
| `fixed-point`, the integer door | the integer model's outputs are its own references, byte for byte: EXACT |

The gate tries them in this order and stops at the first that opens. When none opens it
fails, with exit code 5.

### The integer door

Float kernels differ from one device to another in their last bits, so no float door is
EXACT across hardware. `integer.py` computes the model in integers instead, and gives
the same bytes on any CPU or GPU
([ADR 0020](../../docs/adr/0020-the-integer-door-for-the-lora-worker.md)). `finetune`
records its logits beside the float ones (`expected_integer` in `fixtures.json`), and
how close it is to the float model (`fixtures.integer` in `genome.json`);
`--no-integer-door` leaves them out.

The integer model is another model than the float one. How close they are is measured,
and not assumed:

```bash
python -m vg_genome measure --genome restored/ --base BASE_DIR --device cuda --door integer
echo '{"fixture_ids": ["fx-000"], "door": "integer"}' | python -m vg_genome door --genome restored/ --base BASE_DIR --device cuda
```

The door reads the base of the rotary embedding from the model's configuration, with no
default. It refuses a model whose own rotary tables, projections or layer types disagree
with that configuration.

### In memory, for acp-compute

The worker of the Return Path runs the same door with the genome on standard input
([ADR 0013](../../docs/adr/0013-worker-restores-the-genome.md)):

```bash
python -m vg_genome door --stdin-genome --base BASE_DIR --device cuda   # acp-compute's genome.door.command
```

```
stdin : {"schema": "vault-genome/door-request/v1", "genome_id": "...",
         "files": {"genome.json": <base64>, "adapter/adapter_config.json": <base64>,
                   "adapter/adapter_model.safetensors": <base64>, "prompts.json": <base64>}}
stdout: {"outputs": {"fx-000": {"dtype": "f32", "shape": [k], "raw_b64": "..."}, ...}}
```

The authority sends the description, the adapter and the prompts, and never the
reference outputs. The door writes nothing to the disk; only the public base model is
there, and it has to match the manifest. Where `prompts.json` says `"integer": true`,
`integer_outputs` stand beside `outputs`: the authority asks for them when the genome
has integer references, and judges them when the float doors do not open.

## Going on from a genome

`finetune --continue GENOME --steps N` takes the steps from where the genome stands to
`N`, and writes the genome that results
([ADR 0040](../../docs/adr/0040-a-genome-carries-the-state-training-stood-in.md)).
Everything but `N` is the genome's own: the base, the data, the hyper-parameters, the
seed, the thread count, the device, the dtype and the fixtures' prompts. A flag that
would set one of them is refused. Before a step is taken, the base, the adapter, the
data, the fixtures and the three files of the state are checked against the digests in
`genome.json`, the place in the data against the recipe, and the optimizer's state
against the adapter, tensor by tensor.

The genome written is the recipe taken to `N`: `recipe.steps` is `N`, and
`recipe.losses` holds all of them. On the same pinned runtime its adapter, fixtures and
state are, byte for byte, what `finetune` writes for that recipe in one go. `replay`
runs the recipe from its first step, and needs to know nothing of the stop.
`training.continued_from` lists the genomes it was continued from, oldest first:

```
"training": {
  "step": 160,
  "continued_from": [{"step": 80, "adapter_sha256": "sha256:…", "created_at": "…", "runtime": {…}}],
  "state": {"dir": "state", "files": {"cursor.json": "sha256:…", "optimizer.safetensors": "sha256:…", "rng.json": "sha256:…"}}
}
```

- Another machine gives the same bytes as far as its arithmetic is the same. A gate that
  opens EXACT there is the condition to expect it, and `replay` there is the proof.
  Where the kernels differ, as on another family of CPU or on a GPU, the result is the
  recipe within a difference that `replay` states (`max_rel_l2`).
- The recipe's thread count goes with the genome. A machine with fewer cores runs that
  many threads all the same.
- A genome without a `training` section restores and passes its gate, and is not
  continued.
- The state is twice the size of the adapter. It is made of the gradients of the
  training data, so it is sealed with the adapter.

## Answering

`answer` is the model answering on the machine it lives on
([ADR 0041](../../docs/adr/0041-a-standby-goes-on-by-itself.md)). It opens the genome as
the door does, with the same checks, and does not start on one that fails them. A prompt
is continued greedily, token by token. The answer names the genome it came from:

```json
{"text": "...", "token_ids": [...], "input_ids": [...],
 "genome": {"adapter_sha256": "sha256:...", "step": 160, "created_at": "..."}, "seconds": 0.4}
```

On one pinned runtime the same prompt and the same genome give the same tokens, so
`--prompt` recomputes an answer that the listener gave.

| Request | Answer |
|---|---|
| `POST /v1/answer`, `{"prompt": "...", "max_new_tokens": 32}` | the answer. 1 to 256 new tokens, 32 by default; a body of at most 64 KiB; the prompt and the answer have to fit the model's context |
| `GET /v1/answer/genome` | the genome that the next answer comes from |

- When training puts the next genome into the directory, the listener opens it under the
  same checks before its next answer. Both are loaded meanwhile, so the process needs
  room for two.
- A state that fails the checks is not served. The one before it goes on answering, the
  answer carries `"stale": true`, and the log says why. The directory is tried again
  before every answer, so a state caught half written is opened once it is whole.
- Off loopback the listener needs `--token-file`. It speaks plain HTTP: TLS, accounts and
  limits for people outside the machine are the deployment's.
- Answers are computed without a cache, one at a time, so a token costs more the longer
  the text before it. That is enough for short answers of a small model. It is not a
  serving engine.
- The answers share the cores with the training. `answer` has its idle threads sleep
  instead of spin (`OMP_WAIT_POLICY=PASSIVE`, unless you set the variable), or each
  process would take the cores from the other. Where answers have to be quick while
  training runs, give them cores of their own.

## Determinism

`determinism.pin` seeds every generator, fixes the thread count and asks for
deterministic kernels, without TF32 and without cuDNN's autotuning. Training takes one
example at a time in the order of the file, with AdamW, gradient clipping and no
dropout. On one machine with one set of libraries, two runs of a recipe give the same
adapter bytes (`tests/`). Between machines the float kernels differ in their last bits,
which the gate measures
([why](../../docs/testing/cross-hardware-determinism.md)).

## Measured

| What | Result | Claim |
|---|---|---|
| Qwen2.5-0.5B-Instruct, a LoRA of rank 8 with 540,672 parameters | a genome of 2.2 MB beside base weights of 988 MB | [C1](../../VERIFIABLE-CLAIMS.md#c1) |
| Its recipe run again on the same machine | the same adapter, bit for bit | [C2](../../VERIFIABLE-CLAIMS.md#c2) |
| Restored on the CPU that sealed it | EXACT, 16 of 16 prompts | [C4](../../VERIFIABLE-CLAIMS.md#c4) |
| Restored on an NVIDIA L4 and on an Intel Xeon | EQUIVALENT, 1.907e-4 and 1.450e-4 at most, every greedy continuation the same | [C5](../../VERIFIABLE-CLAIMS.md#c5) |
| Qwen2.5-7B-Instruct in bfloat16 on an NVIDIA L4 | a genome of 10.1 MB, EXACT on that GPU | [C16](../../VERIFIABLE-CLAIMS.md#c16) |
| Qwen2.5-32B-Instruct on a confidential NVIDIA H100 | a genome of 33.6 MB, EXACT | [C26](../../VERIFIABLE-CLAIMS.md#c26) |
| The integer door on an Intel Xeon and an NVIDIA L4 | the same bytes, on 16 of 16 prompts at 0.5B and on the 3 compared at 7B | [C19](../../VERIFIABLE-CLAIMS.md#c19) |
| Training continued on another machine after a loss | byte for byte the uninterrupted run | [C61](../../VERIFIABLE-CLAIMS.md#c61) |
| A standby that trains, seals and answers by itself | 26 answers while it trains | [C62](../../VERIFIABLE-CLAIMS.md#c62) |

A model in bfloat16 on another kind of processor fails the default tolerance of the float
door ([known limits](../../KNOWN_ISSUES.md#models)).

## Tests

```bash
PYTHONPATH=. python -m pytest -q tests/        # a tiny random Llama, built locally
VG_GENOME_WORKER=$PWD go test -run TestGenomeGate_RealWorker ../../cmd/acpctl/
VG_GENOME_WORKER=$PWD go test -run TestGenomeReconstructor_RealDoor ../../internal/compute/worker/
```
