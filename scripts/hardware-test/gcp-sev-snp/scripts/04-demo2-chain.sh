#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 04-demo2-chain.sh: seal a chain of six small generations, check that each
# names its parent, walk from the last to the first, and open the one in the
# middle. It runs on the Confidential VM. Bundles that are already in
# ~/vg/generations/ are used as they are.

set -euo pipefail

ACPCTL="${ACPCTL:-./acpctl}"
NUM_GENS="${NUM_GENS:-6}"

cd ~/vg

if [ -d generations ] && [ "$(ls -A generations/*.genome 2>/dev/null | wc -l)" -ge 1 ]; then
  echo "=== using existing chain bundles in ./generations/ ==="
  ls -lh generations/
else
  echo "=== no chain bundles found — sealing $NUM_GENS fresh ones ==="
  mkdir -p generations test-payloads keys
  for i in $(seq 0 $((NUM_GENS - 1))); do
    mkdir -p "test-payloads/cycle-$i"
    # Each generation needs content of its own. What it is does not matter.
    echo "generation $i" >"test-payloads/cycle-$i/marker.txt"
    echo "epoch $(date +%s%N)" >>"test-payloads/cycle-$i/marker.txt"
  done

  PARENT_FLAG=""
  for i in $(seq 0 $((NUM_GENS - 1))); do
    BUNDLE="generations/gen-$i.genome"
    "$ACPCTL" genome seal \
      --content-dir="test-payloads/cycle-$i" \
      $PARENT_FLAG \
      --output="$BUNDLE" \
      --key-out="keys/gen-$i.key" \
      --force
    PARENT_FLAG="--parent=$BUNDLE"
  done
fi

mkdir -p evidence

echo
echo "=== chain validation ==="
"$ACPCTL" genome chain --dir=generations | tee evidence/demo2-chain.txt

echo
echo "=== lineage walk from latest generation back to genesis ==="
LATEST=$(ls -1 generations/gen-*.genome | tail -1)
"$ACPCTL" genome lineage --bundle="$LATEST" --dir=generations \
  | tee evidence/demo2-lineage.txt

echo
echo "=== rewind to a middle generation ==="
MID_BUNDLE=$(ls -1 generations/gen-*.genome | awk '{line[NR]=$0} END{print line[int(NR/2)+1]}')
"$ACPCTL" genome rewind \
  --bundle="$MID_BUNDLE" \
  --key-file="keys/$(basename "$MID_BUNDLE" .genome).key" \
  --target=/tmp/demo2-rewind \
  | tee evidence/demo2-rewind.txt

echo
echo "=== Demo 2 complete ==="
echo "Next: ./scripts/05-inference-test.sh (optional)"
