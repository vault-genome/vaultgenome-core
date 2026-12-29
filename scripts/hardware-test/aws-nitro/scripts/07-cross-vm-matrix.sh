#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 07-cross-vm-matrix.sh: put the records of several instances side by side in
# one table. Run it on your computer.
#
# usage: 07-cross-vm-matrix.sh <folder of the records>
#
# The folder holds one folder for each instance, named 01-VM1-<zone>,
# 02-VM2-<zone> and so on. The script reads three files in each:
#   00-vm-identity.txt          from 02e: instance, region, zone
#   05-attestation-parsed.json  from 02e: module id, user_data
#   06-chain-validation.json    from 08: each check and its result
#
# Writes CROSS-VM-MATRIX.md in the folder it was given. It runs with the bash
# 3.2 of macOS.

set -euo pipefail

ROOT="${1:-}"
[ -n "${ROOT}" ] && [ -d "${ROOT}" ] || {
  echo "Usage: $0 <evidence-root-dir>" >&2
  exit 1
}
cd "${ROOT}"

OUT="${PWD}/CROSS-VM-MATRIX.md"

VM_DIRS=()
while IFS= read -r line; do
  VM_DIRS+=("$line")
done < <(find . -maxdepth 1 -mindepth 1 -type d -name '0[0-9]-VM*' | sort)
[ "${#VM_DIRS[@]}" -gt 0 ] || { echo "No VM directories found in ${ROOT}" >&2; exit 1; }

mark() {
  if [ "$1" = "true" ]; then echo "✓"; else echo "✗"; fi
}

extract_identity() {
  grep "^$2:" "$1" | head -1 | sed "s/^$2:[[:space:]]*//"
}

{
  echo "# Cross-VM AWS Nitro Enclaves Attestation Matrix"
  echo ""
  echo "**Generated:** $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "**Instances:** ${#VM_DIRS[@]}"
  echo "**Kit:** \`scripts/hardware-test/aws-nitro/\`"
  echo "**Anchor:** AWS Nitro Root CA G1 (\`CN=aws.nitro-enclaves, O=Amazon, C=US\`)"
  echo ""
  echo "---"
  echo ""

  echo "## 1. Hardware identity"
  echo ""
  echo "\`module_id\` names the instance and the enclave whose Nitro Security Module"
  echo "signed the document."
  echo ""
  echo "| VM | Region | AZ | Instance ID | Module ID |"
  echo "|----|--------|-----|-------------|-----------|"
  for vm_dir in "${VM_DIRS[@]}"; do
    name=$(basename "${vm_dir}" | sed 's/^[0-9]*-//')
    iid=$(extract_identity "${vm_dir}/00-vm-identity.txt" "Instance ID")
    region=$(extract_identity "${vm_dir}/00-vm-identity.txt" "Region")
    az=$(extract_identity "${vm_dir}/00-vm-identity.txt" "Availability Zone")
    mid=$(jq -r '.module_id' "${vm_dir}/05-attestation-parsed.json")
    short_id=$(echo "$name" | cut -d- -f1)
    echo "| ${short_id} | ${region} | ${az} | \`${iid}\` | \`${mid}\` |"
  done
  echo ""

  echo "## 2. Workload binding (REPORT_DATA / user_data)"
  echo ""
  echo "Each enclave asks for its document with the \`report-data.bin\` of its image, the"
  echo "SHA-512 of the build manifest, and the Nitro hypervisor signs it in as"
  echo "\`user_data\`. Which image asked is told by PCR0, below."
  echo ""
  echo "| VM | user_data (first 32 bytes) | Match expected |"
  echo "|----|-----------------------------|----------------|"
  for vm_dir in "${VM_DIRS[@]}"; do
    short_id=$(basename "${vm_dir}" | sed 's/^[0-9]*-//' | cut -d- -f1)
    ud=$(jq -r '.user_data' "${vm_dir}/05-attestation-parsed.json" | head -c 64)
    ud_match=$(jq -r '.user_data_match' "${vm_dir}/06-chain-validation.json")
    echo "| ${short_id} | \`${ud}…\` | $(mark "${ud_match}") |"
  done
  echo ""

  echo "## 3. Cryptographic chain validation per VM"
  echo ""
  echo "Each attestation document is COSE_Sign1 (CBOR/COSE wire format), signed"
  echo "with ECDSA P-384 over SHA-384. Validation checks:"
  echo ""
  echo "1. **chain** — each cert in cabundle signed by the previous one"
  echo "2. **anchor** — root of cabundle matches AWS Nitro Root CA G1 fingerprint"
  echo "3. **COSE_Sign1** — leaf cert public key verifies the COSE signature"
  echo "4. **user_data** — payload's \`user_data\` field matches expected SHA-512"
  echo ""
  printf "| Check |"
  for vm_dir in "${VM_DIRS[@]}"; do
    short_id=$(basename "${vm_dir}" | sed 's/^[0-9]*-//' | cut -d- -f1)
    printf " %s |" "${short_id}"
  done
  printf "\n|---|"
  for _ in "${VM_DIRS[@]}"; do printf '%s' "---|"; done
  printf "\n"

  printf "| Attestation document captured |"
  for vm_dir in "${VM_DIRS[@]}"; do
    if [ -s "${vm_dir}/04-attestation-document.bin" ]; then printf " ✓ |"; else printf " ✗ |"; fi
  done
  printf "\n"

  printf "| Chain valid (cabundle integrity) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    cv=$(jq -r '.chain_valid' "${vm_dir}/06-chain-validation.json")
    printf " %s |" "$(mark "$cv")"
  done
  printf "\n"

  printf "| Anchor valid (Root CA G1) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    av=$(jq -r '.anchor_valid' "${vm_dir}/06-chain-validation.json")
    printf " %s |" "$(mark "$av")"
  done
  printf "\n"

  printf "| COSE_Sign1 (ECDSA P-384) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    cs=$(jq -r '.cose_valid' "${vm_dir}/06-chain-validation.json")
    printf " %s |" "$(mark "$cs")"
  done
  printf "\n"

  printf "| user_data binding (SHA-512 manifest) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    udm=$(jq -r '.user_data_match' "${vm_dir}/06-chain-validation.json")
    printf " %s |" "$(mark "$udm")"
  done
  printf "\n"

  printf "| PCR0 non-zero (production mode marker) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    nz=$(jq -r '.pcr0_nonzero // false' "${vm_dir}/06-chain-validation.json")
    printf " %s |" "$(mark "$nz")"
  done
  printf "\n"

  printf "| PCR0 matches expected (built .eif binding) |"
  for vm_dir in "${VM_DIRS[@]}"; do
    me=$(jq -r '.pcr0_matches_expected // false' "${vm_dir}/06-chain-validation.json")
    if [ "$me" = "null" ]; then me="false"; fi
    printf " %s |" "$(mark "$me")"
  done
  printf "\n"

  printf "| **All core checks pass** |"
  for vm_dir in "${VM_DIRS[@]}"; do
    ap=$(jq -r '.all_pass' "${vm_dir}/06-chain-validation.json")
    printf " **%s** |" "$(mark "$ap")"
  done
  printf "\n"

  printf "| **Production-grade (core + non-zero PCR0 + match)** |"
  for vm_dir in "${VM_DIRS[@]}"; do
    pg=$(jq -r '.production_grade // false' "${vm_dir}/06-chain-validation.json")
    printf " **%s** |" "$(mark "$pg")"
  done
  printf "\n"
  echo ""

  echo "## 4. Certificate chain"
  echo ""
  echo "Every chain begins at one root, \`CN=aws.nitro-enclaves\`, and goes through the"
  echo "certificates of its region, its zone and its instance."
  echo ""
  for vm_dir in "${VM_DIRS[@]}"; do
    short_id=$(basename "${vm_dir}" | sed 's/^[0-9]*-//' | cut -d- -f1)
    region=$(extract_identity "${vm_dir}/00-vm-identity.txt" "Region")
    az=$(extract_identity "${vm_dir}/00-vm-identity.txt" "Availability Zone")
    echo "**${short_id} (${region} ${az})**"
    echo ""
    jq -r '.cert_chain[]' "${vm_dir}/06-chain-validation.json" | nl -nrz -w2 -s'. '
    echo ""
  done

  echo "## 5. Attestation timestamps"
  echo ""
  echo "Each is the time of the Nitro hypervisor that signed the document."
  echo ""
  echo "| VM | Timestamp (UTC) | Unix ms |"
  echo "|----|-----------------|---------|"
  for vm_dir in "${VM_DIRS[@]}"; do
    short_id=$(basename "${vm_dir}" | sed 's/^[0-9]*-//' | cut -d- -f1)
    ms=$(jq -r '.timestamp_ms' "${vm_dir}/06-chain-validation.json")
    # GNU date takes the seconds with -d @, that of macOS with -r.
    iso=$(date -u -d "@$((ms / 1000))" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null \
       || date -u -r "$((ms / 1000))" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "—")
    echo "| ${short_id} | ${iso} | ${ms} |"
  done
  echo ""

  echo "The kit's \`README.md\` says how to make each record and this table."
} > "${OUT}"

echo "=== ✓ matrix written to ${OUT} ==="
wc -l "${OUT}"
