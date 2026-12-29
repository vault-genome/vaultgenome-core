#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02-capture-attestation.sh: ask the chip for an attestation report.
#
# It builds snpreport.go, which asks /dev/sev-guest for a report over 64
# random bytes. The 1184 bytes go to ~/vg/evidence/snp-attestation-report.bin,
# the first 96 of them as text to snp-attestation-report.hex, and the kernel's
# lines on SEV to kernel-sev.txt. 02b-cryptographic-attestation.sh takes a
# report of its own and verifies it.

set -euo pipefail

cd ~/vg

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ ! -x ./snpreport ]; then
  cp "$SCRIPT_DIR/snpreport.go" ./snpreport.go
  go build -o snpreport snpreport.go
fi

mkdir -p evidence

echo "=== requesting AMD SEV-SNP attestation report from /dev/sev-guest ==="
sudo ./snpreport evidence/snp-attestation-report.bin
sudo chown "$USER:$USER" evidence/snp-attestation-report.bin

echo
echo "=== file metadata ==="
ls -lh evidence/snp-attestation-report.bin
echo "size in bytes (should be 1184): $(stat -c %s evidence/snp-attestation-report.bin)"
echo "sha256: $(sha256sum evidence/snp-attestation-report.bin | awk '{print $1}')"

echo
echo "=== first 96 bytes ==="
xxd -l 96 evidence/snp-attestation-report.bin | tee evidence/snp-attestation-report.hex

echo
echo "=== capture kernel SEV log too ==="
# Ubuntu lets only root read the kernel log. An empty one is no failure.
sudo journalctl -k --no-pager 2>/dev/null | grep -iE "sev|memory encryption" | head -10 \
  > evidence/kernel-sev.txt || true
cat evidence/kernel-sev.txt

echo
echo "=== done. attestation captured ==="
echo "Next: ./scripts/03-demo1-single-bundle.sh"
