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
#   02-report-data.hex          from 02b: SHA-256 of the manifest
#   06-intel-chain-verify.txt   from 02b: the enclave, Intel's verifier
#   07-oe-verify.txt            from 02b: Open Enclave's verifier
#   19-maa-jwt-verify.txt       from 02f: the signature of Microsoft's token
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

# status <file> <what a good one says>
status() {
  if [ ! -s "$1" ]; then
    echo "⏳"
  elif grep -q "$2" "$1"; then
    echo "✓"
  else
    echo "✗"
  fi
}

{
  echo "# Cross-VM Azure SGX Cryptographic Attestation Matrix"
  echo
  echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "## VM count: ${#VM_DIRS[@]}"
  echo
  echo "## The enclave (MRENCLAVE — the same code has the same value on every VM)"
  echo
  echo "| VM | MRENCLAVE (from the quote) |"
  echo "|---|---|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}")
    mrenclave=$(awk '/^MRENCLAVE:/ {print $2; exit}' "${vm_dir}/06-intel-chain-verify.txt" 2>/dev/null || true)
    if [ -n "${mrenclave}" ]; then
      echo "| ${name} | \`${mrenclave:0:32}…${mrenclave: -16}\` |"
    else
      echo "| ${name} | _not captured_ |"
    fi
  done
  echo
  echo "## Workload binding (REPORT_DATA = SHA-256 of manifest, then 32 zero bytes)"
  echo
  echo "| VM | REPORT_DATA (first 64 hex) |"
  echo "|---|---|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}")
    rd=$(cat "${vm_dir}/02-report-data.hex" 2>/dev/null | tr -d '\n' || true)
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

  printf "| Quote captured |"
  for vm_dir in "${VM_DIRS[@]}"; do
    if [ -f "${vm_dir}/04-sgx-quote.bin" ] && [ -s "${vm_dir}/04-sgx-quote.bin" ]; then
      printf " ✓ |"
    else
      printf " ✗ |"
    fi
  done
  printf "\n"

  printf "| REPORT_DATA in the quote is the manifest's |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/06-intel-chain-verify.txt" "workload binding verified")"
  done
  printf "\n"

  printf "| Intel chain (Quote → PCK → Intel SGX Root), Intel's library |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/06-intel-chain-verify.txt" "chain VALIDATED")"
  done
  printf "\n"

  printf "| Intel chain, oeverify |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/07-oe-verify.txt" "Evidence verification succeeded")"
  done
  printf "\n"

  printf "| MAA chain (Microsoft JWT) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    printf " %s |" "$(status "${vm_dir}/19-maa-jwt-verify.txt" "MAA JWT signature VALID")"
  done
  printf "\n"

  echo
  echo "Legend: ✓ verified · ✗ failed · ⏳ no result in the record"
} > "${OUT}"

echo "=== ✓ matrix written to ${OUT} ==="
cat "${OUT}"
