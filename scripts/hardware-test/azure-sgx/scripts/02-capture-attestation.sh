#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02-capture-attestation.sh: make a first SGX quote on this VM.
#
# oeutil, a tool of the Open Enclave SDK, starts a small enclave of its own and
# writes its quote and claims to ~/vg/evidence/sgx-quote.bin. This shows that
# the VM can quote. It says nothing of the workload:
# 02b-cryptographic-attestation.sh makes a quote over the workload's manifest
# and verifies its chain, and 02f-capture-maa-jwt.sh has Microsoft's service
# verify the same quote.
#
# It ends with 1 when no quote was made.

set -euo pipefail

cd ~/vg
mkdir -p evidence

OEUTIL=""
for cand in /opt/openenclave/bin/oeutil /usr/local/bin/oeutil "$(command -v oeutil 2>/dev/null)"; do
  if [ -x "${cand}" ]; then OEUTIL="${cand}"; break; fi
done

if [ -z "${OEUTIL}" ]; then
  echo "ERROR: oeutil not found, so no quote can be made. 01-bootstrap-vm.sh installs it with Open Enclave."
  if [ -c /dev/sgx_enclave ] && [ -c /dev/sgx_provision ]; then
    {
      echo "=== SGX device smoke test ==="
      echo "/dev/sgx_enclave:    $(stat -c '%A %u:%g %s bytes' /dev/sgx_enclave)"
      echo "/dev/sgx_provision:  $(stat -c '%A %u:%g %s bytes' /dev/sgx_provision)"
      echo "captured_at:         $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } | tee evidence/sgx-device-smoke.txt
  else
    echo "ERROR: Cannot find SGX devices either. Aborting."
  fi
  exit 1
fi

echo "=== using oeutil at ${OEUTIL} ==="
"${OEUTIL}" --help >/dev/null 2>&1 || true

echo
echo "=== generate SGX evidence (quote + claims) via oeutil ==="
# The flags are those of Open Enclave 0.19. -f sgx_ecdsa asks for a DCAP
# (ECDSA) quote. -p out quotes through aesmd, because this login session is not
# in the group sgx_prv yet (see 02b). -o names the evidence file, -e the
# endorsements.
if "${OEUTIL}" generate-evidence -f sgx_ecdsa -p out -o evidence/sgx-quote.bin -e evidence/sgx-endorsements.bin 2>&1 | tee evidence/sgx-quote-generation.txt; then
  echo "✓ quote generated"
else
  echo "ERROR: oeutil generate-evidence failed. See evidence/sgx-quote-generation.txt"
  echo "       Common causes: aesmd not running, /dev/sgx_provision permissions,"
  echo "                      missing az-dcap-client for collateral."
  exit 1
fi

echo
echo "=== file metadata ==="
ls -lh evidence/sgx-quote.bin
echo "size in bytes: $(stat -c %s evidence/sgx-quote.bin)"
echo "sha256: $(sha256sum evidence/sgx-quote.bin | awk '{print $1}')"

echo
echo "=== first 96 bytes (quote header preview) ==="
xxd -l 96 evidence/sgx-quote.bin | tee evidence/sgx-quote.hex

echo
echo "=== capture kernel SGX log too ==="
journalctl -k --no-pager 2>/dev/null | grep -iE "sgx|enclave" | head -20 \
  > evidence/kernel-sgx.txt
cat evidence/kernel-sgx.txt

echo
echo "=== done. raw quote captured ==="
echo "Next:"
echo "  ./scripts/03-demo1-single-bundle.sh         # Demo 1 workload"
echo "  ./scripts/02b-cryptographic-attestation.sh  # Intel chain validation"
echo "  ./scripts/02f-capture-maa-jwt.sh            # Microsoft MAA JWT"
