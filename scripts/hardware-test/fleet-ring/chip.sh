#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What a machine of the ring knows of its own chip, for the ring's anchors:
# sourced by server.sh and custodian.sh in the machine's home, never run
# alone.
#
# shellcheck shell=bash

# chip_ready: what the chip's reports are read through, set up and looked
# at, in live/chip.txt — as authority-quorum's tsm does. A family with no
# vTPM gives them through configfs-tsm; on Azure there is no sev-guest device
# and no configfs-tsm under the paravisor: the report is the one the vTPM
# holds, read with tpm2-tools; Compute Engine's family with a vTPM has both.
chip_ready() {
  # The chips' certificates a verifier of this machine fetches from AMD are
  # kept here (verifiers.py names it).
  mkdir -p live vcek-cache
  if [ "$VG_TEE" = azure-sev-snp ]; then
    vtpm_tools || { echo "the vTPM cannot be read without tpm2-tools" | tee live/chip.txt; return 1; }
    { ls -la /dev/tpm0 /dev/tpmrm0 2>&1; tpm2_nvreadpublic 2>&1 | grep -A3 0x1400001; } > live/chip.txt 2>&1 || true
    return 0
  fi
  modprobe sev-guest 2> /dev/null || {
    apt_install "linux-modules-extra-$(uname -r)" || true
    modprobe sev-guest 2> /dev/null || true
  }
  mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
  local n=0
  while [ ! -d /sys/kernel/config/tsm/report ] && [ "$n" -lt 30 ]; do sleep 1; n=$((n + 1)); done
  { ls -la /sys/kernel/config/tsm/report 2>&1; ls -la /dev/sev-guest 2>&1; } > live/chip.txt 2>&1 || true
  [ -d /sys/kernel/config/tsm/report ] || { echo "no configfs-tsm report directory: the chip's reports cannot be read" | tee -a live/chip.txt; return 1; }
  if [ "$VG_TEE" = gcp-sev-snp-vtpm ]; then
    vtpm_tools || { echo "the vTPM cannot be read without tpm2-tools" | tee -a live/chip.txt; return 1; }
  fi
}
# apt_install <package>: from the distribution's archive, once the machine's
# own first updates leave the lock. The archive is asked again when it does
# not give the package; it fails, and says what apt said last, when it gave
# none in five times.
apt_install() {
  local said=""
  export DEBIAN_FRONTEND=noninteractive
  for _ in $(seq 1 60); do fuser /var/lib/dpkg/lock-frontend > /dev/null 2>&1 || break; sleep 5; done
  for _ in 1 2 3 4 5; do
    if said="$(apt-get -o DPkg::Lock::Timeout=300 update -qq 2>&1 && apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$1" 2>&1)"; then return 0; fi
    sleep 10
  done
  echo "$1 could not be installed: $(tail -3 <<< "$said")"
  return 1
}
vtpm_tools() { command -v tpm2_nvread > /dev/null 2>&1 || apt_install tpm2-tools; }

# chip_prefetch: on Compute Engine and Azure, the certificate AMD gives for
# this machine's chip at its TCB, in the machine's cache (vcek-cache), as
# the verifiers of every family with a VCEK name it — fetched by acpctl tee
# prefetch, which verifies this machine's own report with AMD reachable (on
# Azure the one its vTPM holds). The runner gives every machine of the ring
# the certificates of all, so that no verifier asks AMD for one when the
# ring starts, as each would at once (a cache is checked on use as a fresh
# one is, and never trusted alone). A report on EC2 carries its VLEK.
chip_prefetch() {
  python3 - "$PWD" "$VG_TEE" <<'PY'
import json, os, sys
H, family = sys.argv[1], sys.argv[2]
# Compute Engine's two families read the chip's report alike, through
# configfs-tsm.
provider = "azure-sev-snp" if family == "azure-sev-snp" else "gcp-sev-snp"
peer = {"provider": provider, "amd_cert_chain_path": H + "/" + open(H + "/chain").read().strip(), "vcek_cache_dir": H + "/vcek-cache"}
if provider == "azure-sev-snp" and os.environ.get("VG_AZURE_WITHOUT"):
    peer["sev_snp"] = {"accept_without": os.environ["VG_AZURE_WITHOUT"].split(",")}
json.dump({"tee": {"provider": provider, "peer": peer}}, open(H + "/prefetch.json", "w"), indent=2)
PY
  "$VG_BIN/acpctl" tee prefetch -config "$PWD/prefetch.json" -json > live/prefetch.json
}

# chip_processor: the model names of this machine's processors as its
# statement names them (internal/shared/machine): each "model name" of
# /proc/cpuinfo once, in the order the system lists them, joined by "; ".
chip_processor() {
  awk '/^model name[ \t]*:/ { v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+$/, "", v)
    if (v != "" && !seen[v]++) out = out (out == "" ? "" : "; ") v } END { print out }' /proc/cpuinfo
}

# chip_chain: on a real chip, its AMD product — in `product` — and the name
# of the chain its reports are signed under — in `chain` — beside the
# machine's other files. Compute Engine's N2D and EC2's m6a are Milan; an
# Azure host's product is the host's to choose, and its report, which the
# vTPM holds, says which (as authority-quorum's chip_product reads it).
chip_chain() {
  local product=milan chain
  if [ "$VG_TEE" = azure-sev-snp ]; then
    tpm2_nvread -C o 0x1400001 -o "$PWD/hcl-report.bin" 2> live/hcl-nvread.err ||
      { echo "the vTPM does not give the chip's report: $(tail -3 live/hcl-nvread.err)"; return 1; }
    product="$(python3 - "$PWD/hcl-report.bin" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
if b[:4] != b"HCLA":
    sys.exit("not an HCL report")
r = b[32:32 + 1184]
version = int.from_bytes(r[0:4], "little")
if version == 0:
    sys.exit("the vTPM holds no report of the chip")
if version < 3:
    sys.exit("a report of version %d does not say which chip it is of" % version)
fam, mod = r[0x188], r[0x189]
if fam == 0x19 and mod <= 0x0F:
    print("milan")
elif fam == 0x19 and (0x10 <= mod <= 0x1F or 0xA0 <= mod <= 0xAF):
    print("genoa")
elif fam == 0x1A and mod <= 0x1F:
    print("turin")
else:
    sys.exit("family %#x model %#x: no product this kit knows" % (fam, mod))
PY
)" || return 1
  fi
  chain="amd-$product-cert_chain.pem"
  [ "$VG_TEE" != aws-sev-snp ] || chain="amd-$product-vlek-cert_chain.pem"
  echo "$product" > product
  echo "$chain" > chain
}
