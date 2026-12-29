#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 07-cross-vm-matrix.sh: put the results of several VMs side by side in one
# table. Run it on your computer.
#
# usage: 07-cross-vm-matrix.sh <folder>
#
# The folder holds one folder for each VM, named 01-VM1-<zone>, 02-VM2-<zone>
# and so on, with the files of that VM's attestation-validation/<VM name>/.
# The script reads:
#   04-attestation-report.bin           the report
#   05-attestation-report-decoded.txt   chip id and REPORT_DATA
#   08-verify-certs.txt                 ARK, ASK, VCEK
#   09-verify-attestation.txt           the report's signature
#   10-verify-report-data-binding.txt   REPORT_DATA against the manifest's hash
#
# Writes CROSS-VM-MATRIX.md in the folder it was given. It runs with the bash
# 3.2 of macOS.

set -euo pipefail

ROOT="${1:-}"
[ -n "${ROOT}" ] && [ -d "${ROOT}" ] || { echo "Usage: $0 <evidence-root-dir>"; exit 1; }
cd "${ROOT}"

OUT="${PWD}/CROSS-VM-MATRIX.md"

VM_DIRS=()
while IFS= read -r line; do
  VM_DIRS+=("$line")
done < <(find . -maxdepth 1 -mindepth 1 -type d -name '0[0-9]-VM*' | sort)
[ "${#VM_DIRS[@]}" -gt 0 ] || { echo "No VM directories found in ${ROOT}"; exit 1; }

# extract_field <decoded report> <name>: the hex lines under a name, joined.
extract_field() {
  { awk -v label="^${2}:" '$0 ~ label {flag=1; next} flag && /^$/{flag=0; next} flag' "${1}" 2>/dev/null || true; } \
    | tr -d ' \n' | tr 'A-F' 'a-f'
}

# status <file> <what a good one says>...
status() {
  local file="$1" want
  shift
  [ -s "$file" ] || { echo "⏳"; return; }
  for want in "$@"; do
    grep -q "$want" "$file" || { echo "✗"; return; }
  done
  echo "✓"
}

{
  echo "# Cross-VM SEV-SNP Cryptographic Attestation Matrix"
  echo
  echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "## VM count: ${#VM_DIRS[@]}"
  echo
  echo "## Hardware identity (Chip IDs — must all be distinct)"
  echo
  echo "| VM | Chip ID (hex) |"
  echo "|---|---|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}")
    chip_id=$(extract_field "${vm_dir}/05-attestation-report-decoded.txt" "Chip ID")
    echo "| ${name} | \`${chip_id:0:32}…${chip_id: -16}\` |"
  done
  echo
  echo "## Workload binding (REPORT_DATA = SHA-512 of manifest — must be distinct per workload)"
  echo
  echo "| VM | REPORT_DATA (first 32 bytes) |"
  echo "|---|---|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}")
    rd=$(extract_field "${vm_dir}/05-attestation-report-decoded.txt" "Report Data")
    echo "| ${name} | \`${rd:0:64}\` |"
  done
  echo
  echo "## Cryptographic checks"
  echo
  printf "| Check |"
  for vm_dir in "${VM_DIRS[@]}"; do
    short=$(basename "${vm_dir}" | sed 's/^[0-9]*-//')
    printf " %s |" "${short}"
  done
  printf "\n|---|"
  for _ in "${VM_DIRS[@]}"; do printf '%s' "---|"; done
  printf "\n"

  printf "| Report captured (1184 bytes) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    if [ -f "${vm_dir}/04-attestation-report.bin" ] && [ "$(wc -c < "${vm_dir}/04-attestation-report.bin" | tr -d ' ')" = "1184" ]; then
      printf " ✓ |"
    else
      printf " ✗ |"
    fi
  done
  printf "\n"

  printf "| Cert chain (ARK → ASK → VCEK) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/08-verify-certs.txt" "ARK was self-signed" "ASK was signed by the AMD ARK" "VCEK was signed by the AMD ASK")"
  done
  printf "\n"

  printf "| Report signature (VCEK → Report) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/09-verify-attestation.txt" "VEK signed the Attestation Report")"
  done
  printf "\n"

  printf "| REPORT_DATA is the manifest's hash |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/10-verify-report-data-binding.txt" "Report Data verified successfully")"
  done
  printf "\n"

  echo
  echo "Legend: ✓ verified · ✗ failed · ⏳ deferred (e.g. AMD KDS unreachable; complete via 02c-deferred-vcek-fetch.sh)"
} > "${OUT}"

echo "=== ✓ matrix written to ${OUT} ==="
cat "${OUT}"
