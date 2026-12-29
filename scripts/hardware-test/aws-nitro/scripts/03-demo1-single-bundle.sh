#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 03-demo1-single-bundle.sh: seal a model, open it, verify it, and try a
# changed copy.
#
# It pulls the model with Ollama, seals it with acpctl, opens the bundle in
# another folder and checks every file there against the envelope. Then it
# changes one byte in a copy of the bundle. That copy must not open: the
# script ends with 1 if it does. All of it runs on the instance, not in the
# enclave.

set -euo pipefail

# The tree, found before the cd below: $0 may be a relative path.
CORE_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"

MODEL="${MODEL:-llama3.2:3b}"
ACPCTL="${ACPCTL:-./acpctl}"
EVIDENCE_DIR="$HOME/vg/attestation-validation/$(hostname)"

cd ~/vg
mkdir -p "$EVIDENCE_DIR"

# Install Ollama if missing
if ! command -v ollama >/dev/null 2>&1; then
  echo "=== installing Ollama ==="
  # The installer is checked before it runs, as 01-bootstrap-vm.sh checks the
  # Go archive. The hash is that of:
  #   curl -fsSL https://ollama.com/install.sh -o install.sh && sha256sum install.sh
  # When ollama.com changes the script, read it and record the new hash and
  # date.
  OLLAMA_INSTALL_SHA256="25f64b810b947145095956533e1bdf56eacea2673c55a7e586be4515fc882c9f"  # ollama.com/install.sh, 2026-10-14
  OLLAMA_INSTALLER="$(mktemp)"
  trap 'rm -f "$OLLAMA_INSTALLER"' EXIT
  curl -fsSL https://ollama.com/install.sh -o "$OLLAMA_INSTALLER"
  if ! echo "${OLLAMA_INSTALL_SHA256}  ${OLLAMA_INSTALLER}" | sha256sum -c -; then
    echo "ERROR: ollama install.sh sha256 mismatch; not running it" >&2
    rm -f "$OLLAMA_INSTALLER"
    exit 1
  fi
  sh "$OLLAMA_INSTALLER"
  rm -f "$OLLAMA_INSTALLER"
fi

# acpctl is built from the tree if it is not here yet.
if [ ! -x "$ACPCTL" ]; then
  echo "=== building acpctl from $CORE_DIR ==="
  cd "$CORE_DIR/cmd/acpctl"
  /usr/local/go/bin/go build -o ~/vg/acpctl .
  cd ~/vg
fi

if [ ! -x "$ACPCTL" ]; then
  echo "ERROR: acpctl binary not found at $ACPCTL"
  exit 1
fi

# The daemon writes the model as the user ollama, so the tree is that user's.
# acpctl reads it as ec2-user, so everybody may read.
echo "=== fixing /usr/share/ollama perms (ollama owner, +rX for all) ==="
sudo chown -R ollama:ollama /usr/share/ollama 2>&1 || true
sudo chmod -R u=rwX,go=rX /usr/share/ollama 2>&1 || true

echo "=== pull the model the demo uses ==="
ollama pull "$MODEL"

# The pull writes manifests that only their owner may read.
sudo chmod -R u=rwX,go=rX /usr/share/ollama 2>&1 || true
ls -ld /usr/share/ollama /usr/share/ollama/.ollama
ls -l /usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library/llama3.2/ | head -3

echo
echo "=== seal ==="
"$ACPCTL" genome seal \
  --model="$MODEL" \
  --ollama-home=/usr/share/ollama/.ollama \
  --output=demo1-bundle.genome \
  --key-out=demo1-bundle.key \
  --force \
  | tee "$EVIDENCE_DIR/demo1-seal.txt"

echo
echo "=== inspect ==="
"$ACPCTL" genome inspect --bundle=demo1-bundle.genome \
  | tee "$EVIDENCE_DIR/demo1-inspect.txt"

echo
echo "=== open into /tmp/demo1-restored ==="
rm -rf /tmp/demo1-restored
"$ACPCTL" genome open \
  --bundle=demo1-bundle.genome \
  --key-file=demo1-bundle.key \
  --target=/tmp/demo1-restored \
  | tee "$EVIDENCE_DIR/demo1-open.txt"

echo
echo "=== verify (re-hash every blob in restored tree) ==="
"$ACPCTL" genome verify \
  --bundle=demo1-bundle.genome \
  --key-file=demo1-bundle.key \
  --restored=/tmp/demo1-restored \
  | tee "$EVIDENCE_DIR/demo1-verify.txt"

echo
echo "=== tamper test: flip one byte at offset 1 MiB inside the sealed bundle ==="
cp demo1-bundle.genome /tmp/tampered.genome
python3 -c 'import sys; f = open(sys.argv[1], "r+b"); f.seek(1 << 20); b = f.read(1)[0]; f.seek(1 << 20); f.write(bytes([b ^ 255]))' /tmp/tampered.genome
echo "1 byte flipped at offset 1 MiB"

set +e
"$ACPCTL" genome rewind \
  --bundle=/tmp/tampered.genome \
  --key-file=demo1-bundle.key \
  --target=/tmp/should-not-exist \
  > "$EVIDENCE_DIR/demo1-tamper.txt" 2>&1
TAMPER_EXIT=$?
set -e

echo "tamper test exit code: $TAMPER_EXIT (non-zero == the edited segment failed authentication, expected)"
cat "$EVIDENCE_DIR/demo1-tamper.txt"
rm -f /tmp/tampered.genome
if [ "$TAMPER_EXIT" -eq 0 ]; then
  echo "ERROR: the changed bundle opened"
  exit 1
fi

echo
echo "=== Demo 1 complete ==="
echo "Next: ./scripts/04-demo2-chain.sh"
