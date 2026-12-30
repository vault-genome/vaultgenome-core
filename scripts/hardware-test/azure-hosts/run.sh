#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Which firmware the hosts have that Azure gives to a Confidential VM on AMD
# SEV-SNP, datacenter by datacenter.
#
#   1. It makes N small VMs in each zone that is named, side by side. The VMs of
#      a region stand at one time, and none has a public address.
#   2. Each reads the report of its chip out of its vTPM (guest.sh), and Azure's
#      agent brings it here.
#   3. The resource groups are deleted, also after a failure. The run ends with
#      4 when one may still stand.
#
# evidence/<stamp>/ holds hosts.tsv, a line for each VM, and what the chips
# signed: <vm>/snp-report.bin. Each subscription numbers the zones its own way,
# so a VM is named after its datacenter. The run ends with 0 when every VM gave
# its report.
#
# Needs az, signed in, and python3: two vCPUs of quota for each VM, for about
# three minutes.
#
# Usage: run.sh [REGION:ZONE=N[,ZONE=N...] ...]        (westeurope:1=3,2=3,3=2)
set -euo pipefail
[ $# -gt 0 ] || set -- westeurope:1=3,2=3,3=2
for a in "$@"; do
  [[ "$a" =~ ^[a-z0-9]+:[1-9]=[1-9][0-9]*(,[1-9]=[1-9][0-9]*)*$ ]] || { echo "not REGION:ZONE=N[,ZONE=N...]: $a" >&2; exit 2; }
done
SIZE="${VG_AZ_SIZE:-Standard_DC2as_v5}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/azure-hosts}"
# shellcheck source-path=SCRIPTDIR source=../../../deploy/lib/second.sh
. "$ROOT/deploy/lib/second.sh"
vg_second "$RAW_DIR/runs"
RG="vg-hosts-$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"; RGS=()
WORK="$(mktemp -d)"
EVIDENCE="$WORK/evidence"; PUBLISHED=0; mkdir -p "$EVIDENCE" "$WORK/vm"
RUNLOG="$EVIDENCE/runner.log"
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  [ -f "$RUNLOG" ] || RUNLOG=/dev/null
  for rg in ${RGS[@]+"${RGS[@]}"}; do
    log "cleanup: deleting the resource group $rg"
    az group delete -n "$rg" --yes --no-wait -o none 2>"$WORK/err" || grep -qE 'NotFound|BeingDeleted' "$WORK/err" || cat "$WORK/err"
  done
  for rg in ${RGS[@]+"${RGS[@]}"}; do
    az group wait -n "$rg" --deleted --timeout 1200 2>"$WORK/err" \
      || { cat "$WORK/err"; echo "WARNING: the resource group $rg may still stand; delete it by hand"; LEFT=1; }
  done
  if [ "$PUBLISHED" = 0 ] && [ -d "$EVIDENCE" ]; then cp -R "$EVIDENCE" "$RAW_DIR/failed-$STAMP" && echo "the run's stage is kept at $RAW_DIR/failed-$STAMP (outside the tree)"; fi
  rm -rf "$WORK"; rmdir "$RAW_DIR/runs/$STAMP"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT
# az vm create asks for a key. Nobody logs in: no VM has a public address.
ssh-keygen -q -t ed25519 -N '' -C "$RG" -f "$WORK/key"

# host GROUP REGION ZONE DATACENTER VM makes a VM and keeps the report of its chip.
host() {
  local f="$WORK/vm/$5" report="$EVIDENCE/$5/snp-report.bin" product
  az vm create -g "$1" -n "$5" -l "$2" --zone "$3" --size "$SIZE" --image Canonical:ubuntu-24_04-lts:cvm:latest \
    --security-type ConfidentialVM --os-disk-security-encryption-type VMGuestStateOnly --enable-vtpm true --enable-secure-boot true \
    --admin-username vgadmin --ssh-key-values "$WORK/key.pub" --vnet-name hosts --subnet hosts --public-ip-address "" --nsg "" -o none 2>"$f.err" || return 0
  az vm run-command invoke -g "$1" -n "$5" --command-id RunShellScript --scripts @"$HERE/guest.sh" --query 'value[0].message' -o tsv >"$f.said" 2>"$f.err" || return 0
  mkdir -p "$EVIDENCE/$5"
  sed -n 's/^REPORT=//p' "$f.said" | base64 -d > "$report"
  # 1184 bytes, signed with ECDSA P-384 (SIGNATURE_ALGO 1).
  [ "$(wc -c < "$report")" -eq 1184 ] && [ "$(od -An -tu4 -j52 -N4 "$report" | tr -d ' ')" = 1 ] || { cp "$f.said" "$f.err"; rm -r "${EVIDENCE:?}/$5"; return 0; }
  # The product line by the CPUID family and model, as the verifier names it (sevProductName).
  product="$(python3 -I - "$report" 2>/dev/null <<'PY'
import sys
r = open(sys.argv[1], "rb").read()
if int.from_bytes(r[0:4], "little") < 3:
    sys.exit("the report does not say which chip it is of")
fam, mod = r[0x188], r[0x189]
if fam == 0x19 and mod <= 0x0F: print("milan")
elif fam == 0x19 and (0x10 <= mod <= 0x1F or 0xA0 <= mod <= 0xAF): print("genoa")
elif fam == 0x1A and mod <= 0x1F: print("turin")
else: sys.exit("CPUID family 0x%02x model 0x%02x: not a known SEV-SNP product line" % (fam, mod))
PY
)" || product="not said"
  python3 -I - "$report" "$4" "$3" "$5" "$product" > "$f.row" <<'PY'
import sys
r, (datacenter, zone, vm, product) = open(sys.argv[1], "rb").read(), sys.argv[2:]
tcb = r[0x180:0x188]  # REPORTED_TCB: the SNP firmware is its byte 6, on Turin 3; the microcode byte 7
print(datacenter, zone, vm, product, "0x%02x" % tcb[3 if product == "turin" else 6], "0x%02x" % tcb[7], int.from_bytes(r[0:4], "little"), r[0x1A0:0x1A8].hex(), sep="\t")
PY
}

asked=0
for a in "$@"; do
  region="${a%%:*}"; rg="$RG-$region"; RGS+=("$rg")
  log "$a: $SIZE, resource group $rg"
  az group create -n "$rg" -l "$region" -o none
  az network vnet create -g "$rg" -n hosts -l "$region" --subnet-name hosts -o none
  for z in $(echo "${a#*:}" | tr ',' ' '); do
    datacenter="$(az account list-locations -o tsv --query "[?name=='$region'].availabilityZoneMappings[] | [?logicalZone=='${z%=*}'].physicalZone")"
    [ -n "$datacenter" ] || { log "$region has no zone ${z%=*} for this subscription"; exit 1; }
    for ((i = 1; i <= ${z#*=}; i++)); do
      asked=$((asked + 1)); host "$rg" "$region" "${z%=*}" "$datacenter" "$datacenter-$i" &
    done
  done
done
wait
printf 'datacenter\tzone\tvm\tproduct\tsnp\tmicrocode\treport_version\tchip\n' > "$EVIDENCE/hosts.tsv"
cat "$WORK"/vm/*.row 2>/dev/null | LC_ALL=C sort >> "$EVIDENCE/hosts.tsv" || true
read_n="$(($(wc -l < "$EVIDENCE/hosts.tsv") - 1))"
for f in "$WORK"/vm/*.err; do
  [ -f "${f%.err}.row" ] || log "$(basename "${f%.err}") gave no report: $(tr '\n' ' ' < "$f" | cut -c1-300)"
done
awk -F'\t' 'NR > 1 { k = $1 "  " $4 "  SNP " $5 "  microcode " $6; vms[k]++; if (!seen[k, $8]++) chips[k]++ } END { for (k in vms) printf "%s: %d VMs on %d chips\n", k, vms[k], chips[k] }' \
  "$EVIDENCE/hosts.tsv" | LC_ALL=C sort | while IFS= read -r l; do log "$l"; done
[ "$read_n" = "$asked" ] || { log "$read_n of $asked VMs gave their report"; exit 1; }
log "each of $asked VMs gave its report"
python3 "$HERE/../redact-record.py" "$EVIDENCE" 2> /dev/null
( cd "$EVIDENCE" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256 > "$WORK/sha256sums.txt" ) && mv "$WORK/sha256sums.txt" "$EVIDENCE/sha256sums.txt"
FINAL="$HERE/evidence/$STAMP"; mkdir -p "$HERE/evidence"
mv "$EVIDENCE" "$FINAL"; EVIDENCE="$FINAL"; PUBLISHED=1; RUNLOG=/dev/null
echo "evidence: $EVIDENCE"
