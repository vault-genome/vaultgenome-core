#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the gpu-7b kit: a model of seven billion parameters goes through the
# genome path on one GPU, and then to the processor beside it.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

ask "every step ran to its end" says steps.txt '^elapsed_seconds=[1-9]'
ask "the sealed genome is less than a hundredth of the base model it was made from" \
  holds '0 < 100 * a["bundle_bytes"] < float(b.split("G")[0]) * 2**30' seal.json base-size.txt
ask "what came out of the bundle is what was sealed, file by file" holds 'carried(a, b, c)' seal.json open.json verify.json
ask "on the GPU that made it the model gave its recorded answers back: EXACT on 16 prompts at the first door" \
  holds 'doors(a, 16) == "pinned-replay EXACT" and b["exact"] == 16 and answers(b, "cuda", 16)' gate-gpu.json measure-gpu.json
ask "trained again there from its recipe it came out the same, bit for bit" \
  holds 'a["device"] == "cuda" and a["exact"] is True and a["losses_equal"] is True' replay-gpu.json
ask "on the processor both float doors refused, and the integer door opened: EXACT on 16 prompts" \
  holds 'doors(a, 16) == "pinned-replay FAIL, native-float FAIL, fixed-point EXACT"' gate-cpu.json
ask "there too the model said the same, word for word" holds 'answers(a, "cpu", 16)' measure-cpu.json

verdict "a model of seven billion parameters came back EXACT from its genome, on the GPU and on the processor"
