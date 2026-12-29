#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the gpu-exact kit: where a processor and a GPU part in floating
# point, and that integers do not part.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

ask "a processor and an NVIDIA GPU ran one model over the same 16 prompts" \
  holds 'a["fixtures"] == 16 and a["cuda"] != "" and a["cuda"] in b and "NVIDIA-SMI" in b' probe.json nvidia-smi.txt
for bits in 32 64; do
  ask "in float$bits the two part at the first block of the model, on every prompt" \
    holds "a['cpu_vs_cuda_f$bits']['first_divergent_layer'] == [1] * 16" probe.json
  ask "in float$bits the likeliest token is the same on every prompt, and so is the order of the first 64" \
    holds "a['cpu_vs_cuda_f$bits']['top1_same'] == a['cpu_vs_cuda_f$bits']['topk_order_same'] == '16/16'" probe.json
done
ask "in integers the last projection gives the same bytes on both" \
  holds '(lambda i: i["int_dot_byte_identical"] is True and i["int_dot_cpu_hash"] == i["int_dot_cuda_hash"] != "")(a["integer_projection"])' probe.json

verdict "a processor and a GPU part at the first block in floating point, and not at all in integers"
