#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 05-inference-test.sh: ask the model the same question before and after its
# files are replaced by those that 03 opened from the bundle, with the same
# seed and temperature 0. It ends with 1 if the two answers differ.
#
# The restored files go into Ollama's own folder,
# /usr/share/ollama/.ollama/models/: a daemon with another OLLAMA_MODELS does
# not always find the model when it starts.

set -euo pipefail

MODEL="${MODEL:-llama3.2:3b}"
PROMPT="${PROMPT:-Name three companies running confidential computing programs.}"
SEED="${SEED:-42}"

cd ~/vg

if [ ! -d /tmp/demo1-restored/models ]; then
  echo "ERROR: /tmp/demo1-restored not found — run 03-demo1-single-bundle.sh first."
  exit 1
fi

echo "=== capture original-daemon response (model in /usr/share/ollama) ==="
sudo systemctl restart ollama
sleep 5
curl -s http://127.0.0.1:11434/api/generate \
  -d "$(printf '{"model":"%s","prompt":%s,"stream":false,"options":{"seed":%d,"temperature":0}}' \
        "$MODEL" "$(printf '%s' "$PROMPT" | python3 -c 'import sys,json; print(json.dumps(sys.stdin.read()))')" "$SEED")" \
  -o evidence/inference-original.json
ORIG=$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["response"])' evidence/inference-original.json)
echo "$ORIG" >evidence/inference-original.txt
echo "$ORIG"

echo
echo "=== overlay restored files onto Ollama default location ==="
sudo systemctl stop ollama
sudo cp -r /tmp/demo1-restored/models/blobs/. /usr/share/ollama/.ollama/models/blobs/
sudo cp -r /tmp/demo1-restored/models/manifests/. /usr/share/ollama/.ollama/models/manifests/
sudo chown -R ollama:ollama /usr/share/ollama/.ollama
sudo systemctl start ollama
sleep 5

echo
echo "=== capture restored-from-bundle response ==="
curl -s http://127.0.0.1:11434/api/generate \
  -d "$(printf '{"model":"%s","prompt":%s,"stream":false,"options":{"seed":%d,"temperature":0}}' \
        "$MODEL" "$(printf '%s' "$PROMPT" | python3 -c 'import sys,json; print(json.dumps(sys.stdin.read()))')" "$SEED")" \
  -o evidence/inference-restored.json
REST=$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["response"])' evidence/inference-restored.json)
echo "$REST" >evidence/inference-restored.txt
echo "$REST"

echo
echo "=== diff ==="
if diff -u evidence/inference-original.txt evidence/inference-restored.txt; then
  echo "✓ BYTE-IDENTICAL: the restored model gives the answer that the original gave"
else
  echo "✗ DIVERGED — investigate"
  exit 1
fi

echo
echo "Next: ./scripts/06-pack-evidence.sh"
