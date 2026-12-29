# ADR 0040 — A genome carries the state training stood in

**Status:** Accepted, 2026-11-10. Extends ADR 0012 ([The sentinel and policy-driven
failover](0012-sentinel-and-policy-driven-failover.md)), ADR 0013 and ADR 0020.

## Context

A genome brings a fine-tuned model back and proves that it came back right. After a
failover that is not enough. The steps the primary took have to be something that
more steps can be added to, and the adapter alone does not allow it.

The worker's training loop is AdamW with gradient clipping over a batch of one, the
examples in file order, with no dropout and no shuffling. Its position after a step
is the adapter; for every adapter tensor AdamW's first and second moments and its
step count; the place in the data; and the generators the runtime seeds.

## Decision

1. **Every genome the worker writes carries that state**, in its directory `state/`:

   | File | Content |
   | --- | --- |
   | `optimizer.safetensors` | for every adapter tensor `<key>/exp_avg`, `<key>/exp_avg_sq` and `<key>/step`, float32 |
   | `cursor.json` | the step, the number of examples, the example the next step takes, the data's SHA-256 |
   | `rng.json` | the state of Python's, numpy's and torch's generators, and of the CUDA device's where training ran there |

   These are tensors and numbers, nothing that a loader executes. `genome.json`
   (schema `vault-genome/lora-genome/v1`) names them in the section `training`:

   ```json
   "training": {
     "step": 160,
     "continued_from": [{"step": 80, "adapter_sha256": "sha256:…", "created_at": "…", "runtime": {}}],
     "state": {"dir": "state", "files": {"cursor.json": "sha256:…", "optimizer.safetensors": "sha256:…", "rng.json": "sha256:…"}}
   }
   ```

   A gate job does not ship the state to its worker, so it never leaves the bundle
   for a gate. A genome without the section restores and passes its gate, and is not
   continued.

2. **`vg-genome finetune --continue GENOME --base BASE --steps N --out OUT` takes
   the steps from where the genome stands to `N`.** Everything else is the genome's:
   the base, the data, the hyper-parameters, the seed, the thread count, the device
   and dtype, the fixtures' prompts. A flag that would set one of them is refused by
   name. `N` is the total to reach, and has to be beyond the genome's step. Before a
   step is taken, these have to agree:
   - the base with the genome's manifest
   - the data, the adapter, the fixtures and each state file with their digests in
     `genome.json`
   - the cursor with the recipe: the step, the data, the number of examples
   - the optimizer's state with the adapter: the same keys and shapes, every tensor
     at the genome's step

3. **The genome written is the recipe taken to `N`**, not a second recipe.
   `recipe.steps` is `N`, `recipe.losses` holds all `N` losses, and
   `recipe.train_seconds` is the sum. `replay` needs to know nothing of the stop: it
   runs the recipe from its first step and compares. `training.continued_from` lists
   the genomes this one was continued from, oldest first: the step each stood at,
   its adapter's SHA-256, when it was written and on what runtime. A genome can be
   continued any number of times. The command's summary gives `adapter_sha256`,
   `step` and `continued_from`.

4. **What is promised, and where.** On one pinned runtime and one arithmetic,
   training continued from a genome yields the adapter, the fixtures and the state
   that the recipe yields in one go, byte for byte. Whether another machine has the
   source's arithmetic is measured, by two instruments:
   - The gate compares the model's outputs. Training uses kernels that a forward
     pass does not, so an EXACT gate is the condition to expect the same steps, not
     the proof of them.
   - `replay` on that machine is the proof. It runs the whole recipe there and
     compares it with the continued adapter.

   Where the kernels differ in their last bits (another CPU family, a GPU), the gate
   says EQUIVALENT, the continued genome is the recipe within that difference, and
   `replay` states it (`max_rel_l2`). `runtime` and `continued_from[].runtime` say
   which machine took which steps.

5. **The recipe's threads, device and dtype go with the genome.** The thread count
   decides how the kernels split their sums, so a machine with fewer cores runs the
   recipe's count all the same. A recipe trained on `cuda` continues on `cuda` or is
   refused.

6. **The state is secret, and sealed with the adapter.** The moments are made of the
   training data's gradients. The sentinel seals the genome directory whole, so
   `state/` is in the bundle's ciphertext, under the same key, and nowhere else.

## Consequences

- A generation is larger. The state is twice the adapter, and the generators add
  about 18 kB. For Qwen2.5-0.5B-Instruct at rank 8 on `q_proj` and `v_proj` (540,672
  parameters) the adapter is 2,175,168 bytes and the state 4,382,827.
- New data, another learning rate or another seed is another recipe, started with
  `finetune`.
- The optimizer is AdamW. On `mps` the device's generator is not carried.
- What runs `--continue` on a standby after a failover is ADR 0041 ([A standby goes
  on by itself](0041-a-standby-goes-on-by-itself.md)).
- On SEV-SNP machines in two clouds a genome continued to step 240 was the recipe in
  one go: 7 files of 7 and 240 losses of 240, on two models of AMD EPYC
  ([C61](../../VERIFIABLE-CLAIMS.md#c61)). A CPU of another family and a GPU have
  not been measured.

## Alternatives

- **Going on from the adapter with a fresh optimizer.** Training arrives somewhere
  else: with the moments set to zero, another adapter comes out.
- **Other data or settings in a continued genome.** It would have no recipe that
  `replay` could run.
- **Leaving out the generators, which this loop does not advance.** The equality of
  decision 4 would then rest on nobody adding dropout or a shuffled order.
