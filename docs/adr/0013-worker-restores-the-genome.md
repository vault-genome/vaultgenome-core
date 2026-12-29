# ADR 0013 — The worker restores the genome

**Status:** Accepted, 2026-09-15. Extended by ADR 0015
([one binary drives the nine stages](0015-one-binary-drives-the-nine-stages.md)),
ADR 0020
([the integer door for the LoRA worker](0020-the-integer-door-for-the-lora-worker.md))
and ADR 0040
([a genome carries the state training stood in](0040-a-genome-carries-the-state-training-stood-in.md)).

## Context

The authority asks one question about a sealed genome: does the model come back
on that attested machine as the model it was? The compute worker, `acp-compute`,
answers it at the other end of the Return Path. A host that keeps a model's
files holds the genome, so the worker has to answer without writing any of it to
a disk.

## Decision

A job is a gate job, and there is no other kind. The authority sends the worker
the model side of a sealed genome, the worker brings the model back in memory
and answers the genome's own reference prompts, and the authority holds the
answers to the sealed references.

### The authority builds the job

`POST /v1/jobs` names a bundle in `genome.bundle_dir`, with its key file when no
escrow envelope lies beside it:

```json
{"genome": {"bundle": "gen-1.genome", "key_file": "gen-1.key"}, "deadline_seconds_from_now": 300}
```

`sagvd` opens the bundle in memory, by the key file or by the envelope
`gen-1.genome.escrow` and its own escrow key. It keeps back the references,
which are the sealed model's outputs, and the state of the training (ADR 0040).
It sends the model side, one sealed component each
([`internal/genome/gatejob`](../../internal/genome/gatejob/gatejob.go)):

| Component | What it carries |
| --- | --- |
| 0 | the descriptor: the genome's ID, and every file with its path, SHA-256, size and component |
| next | `genome.json` and every file of the adapter |
| next | `prompts.json`: the fixtures' prompts, without the expected outputs |

The additional data of a component binds it to its job and to its place in it.
The answer has one canonical encoding, so `expected_output_max_bytes` is the
exact size of a right one.

### The worker restores in memory

The one backend is `worker.GenomeReconstructor`. It holds every component to the
descriptor, gives the files to the door (the program its `genome.door` names) as
one JSON document on standard input, and returns the door's outputs. The
reference door is `python -m vg_genome door --stdin-genome --base BASE_DIR`
([`workers/genome`](../../workers/genome/README.md)). It checks the adapter and
the public base model on the worker's disk against the genome, pins the runtime,
applies the adapter from memory and recomputes each prompt. It writes nothing,
and the worker never sees a reference it could echo.

### The authority judges the answer

When the Return Path has checked the answer's bindings, size and signature,
`sagvd` descends the ladder of ADR 0008
([the equivalence gate](0008-equivalence-gate.md)): `pinned replay`, byte for
byte; `native float`, within the operator's tolerance (`genome.gate`);
`integer`, for a genome that carries integer references.

| Outcome | The job |
| --- | --- |
| a door opens | `succeeded`; `GET /v1/jobs/{id}` shows the level, the door, every attempt and the verdict signed by the authority |
| no door opens | `failed`, `gate_failed`; the attempts are shown |
| the answer is another genome's, or cannot be read | `failed`, `gate_output_invalid`, an integrity failure |
| the door cannot run, or the base model is not the genome's | `failed`, `door_failed`, with the reason |

`sagvd_gate_verdicts_total{level}` counts the verdicts.

## Consequences

- A job ends in a verdict on a restored model
  ([C11](../../VERIFIABLE-CLAIMS.md#c11)).
- `acp-compute` links no code that writes a genome to a disk;
  `TestInvariant_07c_AuthorityLinksNoMaterialisation` holds it to that.
- A worker's host carries Python, the pinned `torch`, `vg_genome` and the
  genome's public base model.
- One job is one frame of at most 128 MiB, with the genome in base64.
  `runtime.max_payload_bytes`, 4 MiB by default, is the operator's bound below
  that, and a genome over it is refused as `genome_too_large`. The LoRA adapter
  of a model of 32 billion parameters fits. A full checkpoint goes by key
  release (ADR 0011,
  [genome v3 and attested self-restore](0011-genome-v3-and-attested-self-restore.md)).
- The authority holds the genome in memory while it seals the job. It writes
  none of it.

## Alternatives

- **A job that carries bytes of the caller's.** Its output says nothing about a
  model.
- **A restore to the worker's disk.** The host would hold the genome.
- **A key release in place of the job.** It is right for a full checkpoint; a
  job asks one attested worker one question.
- **A tolerance carried by the job.** Whoever holds the API token could then
  loosen what the operator decided.
