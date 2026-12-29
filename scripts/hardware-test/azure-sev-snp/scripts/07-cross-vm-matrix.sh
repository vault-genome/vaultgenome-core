#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 07-cross-vm-matrix.sh: put the results of several VMs side by side in one
# table. Run it on your computer.
#
# usage: 07-cross-vm-matrix.sh <folder>
#
# The folder holds one folder for each VM, named 01-VM1-<region>,
# 02-VM2-<region> and so on, with the files of that VM's
# attestation-validation/<VM name>/. The script reads:
#   04-attestation-report.bin           from 02b: the report
#   05-attestation-report-decoded.txt   from 02b: chip id and REPORT_DATA
#   08-verify-certs.txt                 from 02b: ARK, ASK, VCEK
#   09-verify-attestation.txt           from 02b: the report's signature
#   14-manifest-binding.txt             from 02b: the quote over the manifest
#   19-maa-jwt-verify.txt               from 02f: the signature of Microsoft's
#                                       token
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
  echo "# Cross-VM Azure SEV-SNP Cryptographic Attestation Matrix"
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
    if [ -n "${chip_id}" ]; then
      echo "| ${name} | \`${chip_id:0:32}…${chip_id: -16}\` |"
    else
      echo "| ${name} | _not captured_ |"
    fi
  done
  echo
  echo "## Binding to the vTPM (REPORT_DATA = SHA-256 of its runtime data, then 32 zero bytes)"
  echo
  echo "| VM | REPORT_DATA (first 64 hex) |"
  echo "|---|---|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}")
    rd=$(extract_field "${vm_dir}/05-attestation-report-decoded.txt" "Report Data")
    if [ -n "${rd}" ]; then
      echo "| ${name} | \`${rd:0:64}\` |"
    else
      echo "| ${name} | _not captured_ |"
    fi
  done
  echo
  echo "## Dual-chain cryptographic checks"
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

  printf "| AMD chain (ARK→ASK→VCEK) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/08-verify-certs.txt" "ARK was self-signed" "ASK was signed by the AMD ARK" "VCEK was signed by the AMD ASK")"
  done
  printf "\n"

  printf "| Report signature (VCEK→Report) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/09-verify-attestation.txt" "VEK signed the Attestation Report")"
  done
  printf "\n"

  printf "| Manifest bound (vTPM quote) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/14-manifest-binding.txt" "over SHA-256(manifest)=.*: VERIFIED")"
  done
  printf "\n"

  printf "| MAA chain (Microsoft JWT) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/19-maa-jwt-verify.txt" "MAA JWT signature VALID")"
  done
  printf "\n"

  echo
  echo "Legend: ✓ verified · ✗ failed · ⏳ no result in the record (e.g. AMD KDS unreachable)"
} > "${OUT}"

echo "=== ✓ matrix written to ${OUT} ==="
cat "${OUT}"
