#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the integer-door kit: a genome made on a processor and one made on a
# GPU give the same bytes on the other of the two.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

ask "every step ran to its end" says steps.txt '^elapsed_seconds=[1-9]'
ask "the processor and the GPU both divide whole numbers exactly" lines 2 divides-exactly.txt '^(cpu|cuda) divides exactly: True$'
ask "what came out of the first bundle is what was sealed, file by file" holds 'carried(a, b, c)' a-seal.json a-open.json a-verify.json
ask "what came out of the second is what was sealed" holds 'a["ok"] is b["ok"] is True and a["payload_sha256"] == b["payload_sha256"]' b-seal.json b-open.json

# The integer door's measure: every prompt is EXACT against the bytes recorded where the model was made.
MEASURED='(lambda m, made, on, prompts: m["door"] == "integer" and m["recipe_device"] == made and m["device"] == on
  and m["fixtures"] == m["exact"] == len(m["results"]) == prompts and all(r["exact"] is True for r in m["results"]))'
SAME='len({r["id"]: r["sha256"] for r in b["results"]}.items() & {r["id"]: r["sha256"] for r in a["results"]}.items())'
ask "the model of half a billion parameters, made on the processor, gave the same bytes on the GPU: 16 prompts of 16" \
  holds "$MEASURED(a, 'cpu', 'cpu', 16) and $MEASURED(b, 'cpu', 'cuda', 16) and $SAME == 16" a-measure-integer-cpu.json a-measure-integer-cuda.json
ask "the model of seven billion, made on the GPU, gave the same bytes on the processor: the 3 prompts compared, of 16" \
  holds "$MEASURED(a, 'cuda', 'cuda', 16) and $MEASURED(b, 'cuda', 'cpu', 3) and $SAME == 3" b-measure-integer-cuda.json b-measure-integer-cpu.json
ask "in integers each model still says what it says in floating point: the same next token on every prompt" \
  holds 'all(m["top1_same"] == m["fixtures"] > 0 and all(r["top1_same"] is True for r in m["results"]) for m in every)' a-measure-integer-cpu.json a-measure-integer-cuda.json b-measure-integer-cuda.json b-measure-integer-cpu.json

ask "with no tolerance the GPU's float doors refused, and the integer door opened: EXACT on 16 prompts" \
  holds 'doors(a, 16) == "pinned-replay FAIL, native-float FAIL, fixed-point EXACT"' a-gate-cuda-tol0.json
ask "with the usual tolerance the GPU's float door opened: EQUIVALENT on 16 prompts" \
  holds 'doors(a, 16) == "pinned-replay FAIL, native-float EQUIVALENT"' a-gate-cuda.json
ask "on the processor that made the model the first door opened: EXACT on 16 prompts" holds 'doors(a, 16) == "pinned-replay EXACT"' a-gate-cpu.json

verdict "in integers the processor and the GPU give the same bytes, whichever of the two made the model"
