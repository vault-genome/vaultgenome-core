#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the gcp-drill kit: a model trained and sealed inside a confidential
# machine comes back on another machine, on its GPU and on its processor.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"
BASE_BYTES=988097824 # the weights of the base model that common.sh names by its revision

finished() { says source/DONE '^DONE$' && says gpu/DONE '^DONE$'; }
ask "both machines did every step to the end" finished
ask "the model was trained and sealed inside a confidential machine, AMD SEV-SNP" \
  says source/system.txt 'Memory Encryption Features active: AMD.* SEV-SNP'
ask "the sealed genome is less than a hundredth of the base model it was made from" \
  holds "0 < 100 * a['bundle_bytes'] < $BASE_BYTES" source/seal.json
ask "on the machine that made it the model gave its recorded answers back: EXACT on 16 prompts" \
  holds 'doors(a, 16) == "pinned-replay EXACT" and answers(b, "cpu", 16)' source/gate-source-cpu.json source/measure-source-cpu.json
ask "trained again there from its recipe it came out the same, bit for bit" \
  holds 'a["exact"] is True and a["losses_equal"] is True' source/replay-source-cpu.json

ask "what came out of the bundle on the other machine is what was sealed, file by file" \
  holds 'carried(a, b, c) and b["tree_sha256"] == d["tree_sha256"]' source/seal.json gpu/open-gpu.json gpu/verify-gpu.json source/open-source.json
# back <gate's report> <measure> <device>: within the gate's tolerance on all 16 prompts, and the same words
back() { holds "doors(a, 16) in ('pinned-replay FAIL, native-float EQUIVALENT', 'pinned-replay EXACT') and answers(b, '$3', 16)" "$1" "$2"; }
ask "on its GPU the model passed the gate on 16 prompts and said the same, word for word" back gpu/gate-gpu.json gpu/measure-gpu.json cuda
ask "on its processor too" back gpu/gate-intel-cpu.json gpu/measure-intel-cpu.json cpu
ask "that processor is of another maker than the one that trained the model" \
  holds '"AMD" in a["runtime"]["processor"] and "Intel" in b["runtime"]["processor"]' source/measure-source-cpu.json gpu/measure-intel-cpu.json
ask "how far a training on the GPU ends from the one on the processor was measured" \
  holds 'a["device"] == "cuda" and a["max_abs_diff"] >= 0' gpu/replay-gpu.json

verdict "a model sealed inside AMD SEV-SNP came back on a GPU and on another maker's processor, with the same answers"
