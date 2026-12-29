#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The Return Path on an AMD SEV-SNP Confidential VM of Azure: sagvd and
# acp-compute both attest as azure-sev-snp, the worker restores a genome that
# was fine-tuned on the VM and answers, and the authority judges the answer
# and puts every decision on the record. Three workers are refused.
#
# The run:
#   1. builds sagvd, acp-compute, acpctl and acp-keygen for linux/amd64 and
#      packs the worker (workers/genome);
#   2. creates the VM (Ubuntu 24.04, secure boot, vTPM), open for ssh to this
#      computer's address only;
#   3. runs cvm-returnpath-azure.sh on it as root over ssh;
#   4. brings the results back to evidence/<stamp>/;
#   5. deletes the VM, its disk and its network, also after a failure. The
#      resource group stays;
#   6. judges the record (check.sh). It ends with 0 when it prints PASS, and
#      with 4 when a machine may still run.
#
# Needs az, signed in, with quota for the VM, Go, python3, curl and an ssh
# key: one Standard_DC4as_v5 for about 15 minutes.
#
# Usage: run.sh [resource-group] [location]     (vg-asnp-weu, westeurope)
#   VG_SIZE             the VM's size, Standard_DC4as_v5 unless set
#   VG_SSH_PUB          the public key for the VM, ~/.ssh/id_ed25519.pub
#                       unless set
#   VG_SSH_FROM         who may reach port 22 of the VM, as <address>/32: this
#                       computer, as api.ipify.org sees it, unless set
#   VG_KEEP_ON_FAILURE  set to anything, it leaves the VM of a failed run for
#                       a look
set -euo pipefail
RG="${1:-vg-asnp-weu}"
LOC="${2:-westeurope}"
SIZE="${VG_SIZE:-Standard_DC4as_v5}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
VM="vg-asnp-$LOW"
ADMIN="vg"
SSH_PUB="${VG_SSH_PUB:-$HOME/.ssh/id_ed25519.pub}"
SSH_KEY="${SSH_PUB%.pub}"
# shellcheck source-path=SCRIPTDIR source=../../../../deploy/lib/ssh-from.sh
. "$ROOT/deploy/lib/ssh-from.sh"
SSH_FROM="${VG_SSH_FROM:-$(vg_ssh_from https://api.ipify.org "set VG_SSH_FROM=<address>/32")}"
IMAGE="Canonical:ubuntu-24_04-lts:cvm:24.04.202607310"
BUILD="$(mktemp -d)"
CREATED=0
OK=0

cleanup() {
  set +e
  if [ "$CREATED" = 1 ] && [ "$OK" = 0 ] && [ -n "${VG_KEEP_ON_FAILURE:-}" ]; then
    echo "cleanup: VG_KEEP_ON_FAILURE is set and the run failed — $VM is left running for a look; delete it yourself (az vm delete -g $RG -n $VM, then its disk, NIC, IP, NSG and VNET)"
    rm -rf "$BUILD"; return
  fi
  if [ "$CREATED" = 1 ]; then
    echo "cleanup: deleting $VM and its disk, NIC, IP, NSG and VNET"
    drop_vm "$RG" "$VM" "$BUILD/create.json"
  fi
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../../end.sh
. "$HERE/../../end.sh"
trap end EXIT

ssh_vm() { ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=15 -o ServerAliveCountMax=8 -o ConnectTimeout=20 "$ADMIN@$IP" "$@"; }
scp_in() { scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -q "$@" "$ADMIN@$IP:in/"; }
scp_back() { scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -q "$ADMIN@$IP:$1" "$2"; }
wait_ssh() { # wait_ssh <minutes>
  local deadline=$(( $(date +%s) + $1 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    ssh_vm -o BatchMode=yes true >/dev/null 2>&1 && return 0
    sleep 10
  done
  echo "no ssh after $1 minutes"; return 1
}

echo "build sagvd, acp-compute, acpctl, keygen (linux/amd64); pack workers/genome"
( cd "$ROOT" && for b in sagvd acp-compute acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
( cd "$ROOT/workers" && COPYFILE_DISABLE=1 tar czf "$BUILD/genome-worker.tgz" --no-xattrs --exclude '__pycache__' --exclude '.pytest_cache' genome )

echo "boot $VM ($IMAGE, $SIZE, $LOC; ssh from $SSH_FROM only)"
az group create -n "$RG" -l "$LOC" >/dev/null
CREATED=1   # before the call: one that fails can leave a disk and a network
az vm create -g "$RG" -n "$VM" -l "$LOC" --image "$IMAGE" --size "$SIZE" \
  --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
  --enable-secure-boot true --enable-vtpm true --os-disk-size-gb 64 \
  --public-ip-sku Standard --admin-username "$ADMIN" --ssh-key-values "@$SSH_PUB" \
  --nsg-rule NONE --query '{ip:publicIpAddress,state:powerState}' -o json > "$BUILD/create.json"
IP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ip"])' "$BUILD/create.json")"
NSG="$(az network nsg list -g "$RG" --query "[?contains(name, '$VM')].name" -o tsv | head -1)"
az network nsg rule create -g "$RG" --nsg-name "$NSG" -n allow-runner-22 --priority 1020 --access Allow --direction Inbound --protocol Tcp \
  --source-address-prefixes "$SSH_FROM" --destination-port-ranges 22 >/dev/null
echo "vm $VM at $IP"
wait_ssh 10

echo "upload"
ssh_vm 'mkdir -p in'
scp_in "$BUILD/sagvd" "$BUILD/acp-compute" "$BUILD/acpctl" "$BUILD/keygen" "$BUILD/genome-worker.tgz" "$HERE/cvm-returnpath-azure.sh"
ssh_vm 'cd in && sha256sum sagvd acp-compute acpctl keygen genome-worker.tgz'

echo "run the guest script as root (about ten minutes: the pinned CPU torch, the fine-tune, the Return Path)"
ssh_vm "sudo env VG_AZURE_WITHOUT=$(cat "$ROOT/deploy/azure/accept-without.txt") bash in/cvm-returnpath-azure.sh /home/$ADMIN" 2>&1 | tee "$BUILD/guest.log" | grep -E '^== |^E2E DONE|failed|FAIL' || true

echo "collect"
GSTAMP="$(ssh_vm 'cat results.stamp' | tr -d '[:space:]')"
[ -n "$GSTAMP" ] || { echo "the guest left no results.stamp; its log:"; tail -40 "$BUILD/guest.log"; exit 1; }
scp_back results.tgz "$BUILD/results.tgz"
echo "results $GSTAMP: $(stat -f%z "$BUILD/results.tgz" 2>/dev/null || stat -c%s "$BUILD/results.tgz") bytes, sha256 $(shasum -a 256 "$BUILD/results.tgz" | cut -d' ' -f1)"
mkdir -p "$HERE/evidence"
tar xzf "$BUILD/results.tgz" -C "$HERE/evidence"
RECORD="$HERE/evidence/$GSTAMP"
cp "$BUILD/guest.log" "$RECORD/runner-guest.log"
# VG_KEEP_ON_FAILURE leaves the VM of a run that the judge fails.
if bash "$HERE/check.sh" "$RECORD" >/dev/null; then OK=1; fi
