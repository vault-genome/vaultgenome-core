# ADR 0008 — The equivalence gate

**Status:** Accepted, 2026-09-13. Extended by ADR 0020
([the integer door for the LoRA worker](0020-the-integer-door-for-the-lora-worker.md)).

## Context

A model restored on another machine has to prove, before it answers anybody,
that it is the model that was sealed. On the runtime that sealed it the outputs
are the same bytes. On another processor, or another build of the math library,
nearly every float differs in its last bits, although the model is the same
([cross-hardware determinism](../testing/cross-hardware-determinism.md),
[C6](../../VERIFIABLE-CLAIMS.md#c6)). Compared by the hashes of its answers, such
a restore looks like another model: a hash cannot say "within 1e-6".

## Decision

1. **Values, not hashes.**
   [`internal/validation/equivalence`](../../internal/validation/equivalence/equivalence.go)
   compares the tensors the restored model gives for the genome's reference
   prompts, its fixtures, with the tensors sealed in the genome. They are `f32`
   or `f64`, little-endian, with a shape.
2. **Criterion.** Equal bytes pass at once. Otherwise every element `a` is held
   to its reference `e` by `|a - e| <= Atol + Rtol*|e|`. A NaN matches only a
   NaN, and an infinity only itself. Another shape is outside the tolerance.
3. **Verdict.** One of three:

   | Level | When |
   | --- | --- |
   | `EXACT` | every output has the bytes of its reference |
   | `EQUIVALENT` | the outputs are within what the tolerance and the policy permit |
   | `FAIL` | more outputs are outside the tolerance than the policy permits |

4. **Critical fixtures.** One of them outside the tolerance is `FAIL`, whatever
   the policy permits.
5. **Policy.** By default one fixture outside the tolerance fails the gate. An
   operator may permit a number of non-critical ones, and the verdict names
   each.
6. **Bound and signed.** The verdict carries the tolerance, the policy, the
   genome's ID and a SHA-256 over the fixtures that does not depend on their
   order. It is signed under the profile's signature suite (ADR 0031,
   [the signature suite](0031-the-signature-suite.md)), and a changed verdict
   does not verify.
7. **Doors.** A door is a way to compute the outputs, and the gate judges what
   comes out of it. The doors are tried in this order, and the first that passes
   decides. When none passes, the model does not come up.

   | Rung | Door | Kind on the record | Tolerance |
   | --- | --- | --- | --- |
   | 0 | pinned replay | `pinned-replay` | zero |
   | 1 | native float | `native-float` | the operator's |
   | 2 | integer | `fixed-point` | zero, against references of its own (ADR 0020) |

## Consequences

- The operator sets the tolerance in advance, and no job can change it. On the
  authority it is `genome.gate.atol`, `rtol` and `max_non_critical_outliers`:
  1e-2, 1e-3 and 0 by default. They are part of the policy version every session
  is pinned to.
- In a job of the authority the gate's verdict is the behavioral dimension of
  the validation. The semantic dimension is judged on the same outputs: the top
  token has to agree at every reference position (ADR 0015,
  [one binary drives the nine stages](0015-one-binary-drives-the-nine-stages.md)).
- A destination that restores a genome by itself has a `genome.gate` of its own,
  and its verdict stands in the receipt its TEE signs (ADR 0011,
  [genome v3 and attested self-restore](0011-genome-v3-and-attested-self-restore.md)).
- `acpctl genome gate` runs the same gate by hand.
- Measured: `EXACT` on the runtime that sealed the genome
  ([C4](../../VERIFIABLE-CLAIMS.md#c4)), `EQUIVALENT` on an NVIDIA L4 and an
  Intel Xeon ([C5](../../VERIFIABLE-CLAIMS.md#c5)).
- The gate compares a model with itself on the genome's own prompts. It does not
  say how good the answers are. In bfloat16 a model on another kind of processor
  fails the default tolerance; `genome.gate.bfloat16` sets one for it
  ([known limits](../../KNOWN_ISSUES.md#models)).

## Alternatives

- **Hashes of the answers, with a budget for those that changed.** A budget wide
  enough for other hardware would hide a swapped model.
