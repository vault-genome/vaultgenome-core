# ADR 0020 — The integer door for the LoRA worker

**Status:** Accepted, 2026-09-16. Extends ADR 0008
([the equivalence gate](0008-equivalence-gate.md)) and ADR 0013
([the worker restores the genome](0013-worker-restores-the-genome.md)).

## Context

The float kernels of a CPU and of a GPU diverge at the first transformer block,
in float32 and in float64 ([C6](../../VERIFIABLE-CLAIMS.md#c6)). So a model
restored on another kind of processor can be equivalent to the sealed one within
a tolerance and never the same bytes. Integer arithmetic gives the same bytes
everywhere. A third door of the gate needs the forward pass of the real model, a
transformer of the Llama family with a LoRA delta, in that arithmetic.

## Decision

[`integer.py`](../../workers/genome/vg_genome/integer.py) computes the restored
model in integers, scheme `vg-integer-door/v1`.

1. **The integer model.** The LoRA delta is merged into the base weight in a
   fixed order.

   | Part | Arithmetic |
   | --- | --- |
   | weights | int8, symmetric for each output channel, with an integer multiplier and shift |
   | activations | 14 bits a row with a power-of-two scale, given to the product as two int8 halves |
   | matrix product | `torch._int_mm`: int8 × int8 → int32, exact |
   | hidden values | int64 with 20 fraction bits |
   | RMSNorm | an integer square root: Newton, a fixed number of steps, a correction |
   | RoPE | tables of cosine and sine, computed with Python's big integers |
   | softmax, SiLU | an integer exponential |

   Two float operations are left, both elementwise on the CPU: the one-time
   quantisation of the weights and the scaling of the final logits.

2. **Its own references.** `finetune` records, beside the float references of
   every fixture, the integer model's logits at the same tokens
   (`expected_integer`), and how close the integer model is to the float one
   (`fixtures.integer`). The genome digests and seals both. `--no-integer-door`
   leaves them out.

3. **The third door.** At rung 2 the integer door (`fixed-point`) is held to its
   own references at tolerance zero: `EXACT` or nothing. It is asked only when
   no float door opened. `acp-bootstrap` and `acpctl genome gate` run the door's
   program a second time with `"door": "integer"` in the request. On the Return
   Path the worker sends the integer outputs beside the float ones, and `sagvd`
   judges them when rungs 0 and 1 fail.

4. **Every device computes alike, or refuses.** A left shift of a signed value
   is a multiplication. Division is exact by a self-test of the device, or is
   done by long division in shifts and subtractions, as on Apple's GPUs. A value
   that could overflow is refused before the operation, by an exact comparison
   that every device makes alike.

## Consequences

- The door proves that the model restored here is the same integer model, bit
  for bit, as the one sealed. It is another model than the float one: how close
  it is, is measured where the genome is made and again by
  `measure --door integer`, and the top-1 check holds the float outputs to the
  float references.
- The same bytes on an Intel Xeon and an NVIDIA L4 at 0.5 and at 7 billion
  parameters are measured, with the distance to the float model beside them
  ([C19](../../VERIFIABLE-CLAIMS.md#c19)).
- A genome carries two references for a fixture and costs one more forward pass
  for each where it is made. One without integer references is judged by the
  float doors alone.
- The door is a proof of identity over a few fixtures and not a way to serve: on a
  CPU a 7B model takes about a minute to build in integers, and then about two
  seconds for a fixture.
- An integer-only transformer is the idea of I-BERT (Kim et al., 2021). The
  arithmetic here is the project's own
  ([prior art and attribution](../prior-art-and-attribution.md)).
