#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What a machine of the ring knows of its own chip, for the ring's anchors:
# sourced by server.sh and custodian.sh in the machine's home, never run
# alone.
#
# shellcheck shell=bash

# chip_chain: on a real chip, its AMD product — in `product` — and the name
# of the chain its reports are signed under — in `chain` — beside the
# machine's other files. Compute Engine's N2D and EC2's m6a are Milan; an
# Azure host's product is the host's to choose, and its report, which the
# vTPM holds, says which (as authority-quorum's chip_product reads it).
chip_chain() {
  local product=milan chain
  if [ "$VG_TEE" = azure-sev-snp ]; then
    tpm2_nvread -C o 0x1400001 -o "$PWD/hcl-report.bin" 2> live/hcl-nvread.err
    product="$(python3 - "$PWD/hcl-report.bin" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
if b[:4] != b"HCLA":
    sys.exit("not an HCL report")
r = b[32:32 + 1184]
if int.from_bytes(r[0:4], "little") < 3:
    sys.exit("the report carries no CPUID family")
fam, mod = r[0x188], r[0x189]
if fam == 0x19 and mod <= 0x0F:
    print("milan")
elif fam == 0x19 and (0x10 <= mod <= 0x1F or 0xA0 <= mod <= 0xAF):
    print("genoa")
else:
    sys.exit("family %#x model %#x: no product this kit knows" % (fam, mod))
PY
)"
  fi
  chain="amd-$product-cert_chain.pem"
  [ "$VG_TEE" != aws-sev-snp ] || chain="amd-$product-vlek-cert_chain.pem"
  echo "$product" > product
  echo "$chain" > chain
}
