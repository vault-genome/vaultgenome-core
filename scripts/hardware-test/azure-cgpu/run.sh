#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A model on a confidential GPU of Azure, and the Return Path that carries it:
# one Standard_NCC40ads_H100_v5 Confidential VM, an AMD SEV-SNP guest with an
# NVIDIA H100 in confidential-computing mode, on Ubuntu 24.04.
#
# The run:
#   1. builds sagvd, acp-compute, acpctl and acp-keygen for linux/amd64;
#   2. creates the VM, open for ssh to this computer's address only, and
#      prepares it with Microsoft's onboarding package: the kernel and
#      NVIDIA's open driver;
#   3. runs cgpu-capture.sh: the SEV-SNP report in the vTPM and the
#      certificates of the chip, two quotes of the PCRs over the run's nonces,
#      the GPU's report with NVIDIA's verdict, and the 7B genome on the H100;
#   4. runs returnpath-cgpu.sh: the Return Path between two daemons that
#      attest as azure-cgpu;
#   5. writes evidence/<stamp>/ and evidence/<stamp>-returnpath/ and judges
#      them: it ends with 0 when it prints PASS;
#   6. deletes the VM, its disk and its network, also after a failure. The run
#      ends with 4 when a machine may still run. The resource group stays.
#
# Reports, certificates, tokens, measurements and logs come back, which are
# public by their nature. No key or seed leaves the VM, and the genome's key
# is shredded on it.
#
# Needs az, signed in, with quota for the VM's 40 vCPUs, Go, git, python3,
# curl and an ssh key: about 25 minutes with the 7B model, at about $9 an
# hour.
#
# Usage: run.sh [resource-group] [location]     (vg-cgpu-weu, westeurope)
#   VG_BASE_REPO, VG_BASE_REV  another base model on Hugging Face and its revision
#   VG_FIPS=1                  every binary is built on the certified Go
#                              Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0)
#                              and every Go process on the guest runs under
#                              GODEBUG=fips140=only, in which a service that
#                              is not approved fails (ADR 0030). The record
#                              must show the module on the daemons and the
#                              tools
#   VG_PROFILE                 the cryptographic profile (ADR 0029): general
#                              unless set, fips under VG_FIPS=1, because
#                              general's first suite is X25519, which
#                              enforcement does not let through
#   VG_SIGSUITE                a signature suite that the profile accepts (ADR
#                              0031), the profile's own unless set
#   VG_SSH_PUB                 the public key for the VM,
#                              ~/.ssh/id_ed25519.pub unless set
#   VG_SSH_FROM                who may reach port 22 of the VM, as <address>/32:
#                              this computer, as api.ipify.org sees it, unless
#                              set
#   VG_KEEP_ON_FAILURE         set to anything, it leaves the VM of a failed run
set -euo pipefail
RG="${1:-vg-cgpu-weu}"
LOC="${2:-westeurope}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
VG_FIPS="${VG_FIPS:-}"
PROFILE="${VG_PROFILE:-}"
if [ "$VG_FIPS" = 1 ]; then
  [ -n "$PROFILE" ] || PROFILE=fips
  [ "$PROFILE" != general ] || { echo "VG_FIPS=1 needs the fips or cnsa profile: general's first suite is X25519, unavailable under enforcement"; exit 2; }
  export GOFIPS140=v1.0.0
fi
[ -n "$PROFILE" ] || PROFILE=general
case "$PROFILE" in general|fips|cnsa) ;; *) echo "VG_PROFILE must be general, fips or cnsa; got $PROFILE"; exit 2;; esac
case "$PROFILE" in cnsa) SIGSUITE_DEFAULT=ecdsa-p384-sha384;; *) SIGSUITE_DEFAULT=ed25519;; esac
SIGSUITE="${VG_SIGSUITE:-$SIGSUITE_DEFAULT}"
case "$SIGSUITE" in ed25519|ecdsa-p384-sha384|ml-dsa-87) ;; *) echo "VG_SIGSUITE must be ed25519, ecdsa-p384-sha384 or ml-dsa-87; got $SIGSUITE"; exit 2;; esac
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
VM="vg-cgpu-$LOW"
ADMIN="vg"
SSH_PUB="${VG_SSH_PUB:-$HOME/.ssh/id_ed25519.pub}"
SSH_KEY="${SSH_PUB%.pub}"
# shellcheck source-path=SCRIPTDIR source=../../../deploy/lib/ssh-from.sh
. "$ROOT/deploy/lib/ssh-from.sh"
SSH_FROM="${VG_SSH_FROM:-$(vg_ssh_from https://api.ipify.org "set VG_SSH_FROM=<address>/32")}"
# shellcheck source-path=SCRIPTDIR source=guest.sh
. "$HERE/guest.sh"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
CREATED=0
OK=0

# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
  if [ "$CREATED" = 1 ] && [ "$OK" = 0 ] && [ -n "${VG_KEEP_ON_FAILURE:-}" ]; then
    echo "cleanup: VG_KEEP_ON_FAILURE is set and the run failed — $VM is left running for a look; delete it yourself (az group delete -n $RG)"
    rm -rf "$BUILD"; return
  fi
  if [ "$CREATED" = 1 ]; then
    echo "cleanup: deleting $VM and its disk, NIC, IP and NSG"
    drop_vm "$RG" "$VM" "$BUILD/create.json"
  fi
  rm -rf "$BUILD"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT

echo "build sagvd, acp-compute, acpctl, acp-keygen (linux/amd64${GOFIPS140:+, GOFIPS140=$GOFIPS140}) and pack workers/genome"
# The binaries are built from a clean checkout of HEAD when no tracked file is
# changed. The records that other kits write into the tree are untracked files,
# and Go would stamp the binaries as modified because of them. A tree with a
# changed tracked file is built as it stands, and stamped so.
SRC="$ROOT"
if [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]; then
  SRC="$BUILD/src"; git -C "$ROOT" worktree add -q --detach "$SRC" HEAD
fi
( cd "$SRC" && for b in sagvd acp-compute acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$SRC" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
[ "$SRC" = "$ROOT" ] || git -C "$ROOT" worktree remove --force "$SRC"
for b in sagvd acp-compute acpctl keygen; do echo "$b: $(go version -m "$BUILD/$b" | awk '$1=="build" && ($2 ~ /^GOFIPS140=/ || $2 ~ /^vcs.revision=/ || $2 ~ /^vcs.modified=/) {printf "%s ", $2}')"; done > "$BUILD/build.txt"
{ echo "tree $(git -C "$ROOT" rev-parse HEAD)"; echo "stamp $STAMP"; echo "profile $PROFILE"; echo "signature_suite $SIGSUITE"; echo "fips ${VG_FIPS:-0}"; echo "gofips140 ${GOFIPS140:-}"; echo "go $(go version | awk '{print $3}')"; } > "$BUILD/run.txt"
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
echo "Microsoft's onboarding package V4.4.1 (pinned by SHA-256)"
onboarding

echo "boot $VM ($IMAGE, Standard_NCC40ads_H100_v5, $LOC; ssh from $SSH_FROM only)"
az group create -n "$RG" -l "$LOC" >/dev/null
CREATED=1   # before the call: one that fails can leave a disk and a network
az vm create -g "$RG" -n "$VM" -l "$LOC" --image "$IMAGE" --size Standard_NCC40ads_H100_v5 \
  --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
  --enable-secure-boot true --enable-vtpm true --os-disk-size-gb 200 \
  --public-ip-sku Standard --admin-username "$ADMIN" --ssh-key-values "@$SSH_PUB" \
  --nsg-rule NONE --query '{ip:publicIpAddress,state:powerState}' -o json > "$BUILD/create.json"
IP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ip"])' "$BUILD/create.json")"
NSG="$(az network nsg list -g "$RG" --query "[?contains(name, '$VM')].name" -o tsv | head -1)"
az network nsg rule create -g "$RG" --nsg-name "$NSG" -n allow-runner-22 --priority 1020 --access Allow --direction Inbound --protocol Tcp \
  --source-address-prefixes "$SSH_FROM" --destination-port-ranges 22 >/dev/null
echo "vm $VM at $IP"

echo "upload"
scp_to "$BUILD/acpctl" "$BUILD/worker.tgz" "$HERE/cgpu-capture.sh" "$HERE/nras_attest.py" "$HERE/gpu-token.py"
ssh_vm 'sha256sum acpctl worker.tgz'

gpu_driver

echo "capture + the genome path on the confidential GPU (${VG_BASE_REPO:-Qwen/Qwen2.5-7B-Instruct}; this takes a while)"
ssh_vm "sudo env VG_STAMP=$STAMP VG_BASE_REPO=${VG_BASE_REPO:-} VG_BASE_REV=${VG_BASE_REV:-} VG_FIPS=${VG_FIPS:-0} bash cgpu-capture.sh 2>&1 | tail -60"

echo "read the evidence back"
mkdir -p "$EVIDENCE"
scp_from "out/$STAMP.tgz"
tar -xzf "$BUILD/$STAMP.tgz" -C "$EVIDENCE" --strip-components=1   # the guest packs out/<stamp>/
( cd "$EVIDENCE" && grep -v ' sha256sums.txt$' sha256sums.txt | shasum -a 256 -c --quiet ) && echo "evidence checksums: ok"
ls "$EVIDENCE" | wc -l
grep -q 'CAPTURE DONE' "$EVIDENCE/steps.txt" || { echo "the capture did not finish cleanly"; cat "$EVIDENCE/steps.txt"; exit 1; }
for f in gate-gpu.json nras-response.json snp-report.bin quote1.msg; do [ -s "$EVIDENCE/$f" ] || { echo "the capture has no $f"; exit 1; }; done
echo "capture evidence: $EVIDENCE"

echo "the Return Path on the guest: sagvd and acp-compute as azure-cgpu, the escrow key sealed to the vTPM, the handshake under gpu_policy.evaluation both"
scp_to "$BUILD/sagvd" "$BUILD/acp-compute" "$BUILD/keygen" "$HERE/returnpath-cgpu.sh"
ssh_vm "sudo env VG_STAMP=$STAMP VG_CAPTURE_STAMP=$STAMP VG_FIPS=${VG_FIPS:-0} VG_PROFILE=$PROFILE VG_SIGSUITE=$SIGSUITE VG_AZURE_WITHOUT=$(cat "$ROOT/deploy/azure/accept-without.txt") bash returnpath-cgpu.sh 2>&1 | tail -40"
mkdir -p "$EVIDENCE-returnpath"
scp_from "out/$STAMP-returnpath.tgz"
tar -xzf "$BUILD/$STAMP-returnpath.tgz" -C "$EVIDENCE-returnpath" --strip-components=1
( cd "$EVIDENCE-returnpath" && grep -v ' sha256sums.txt$' sha256sums.txt | shasum -a 256 -c --quiet ) && echo "return path checksums: ok"
grep -q 'RETURNPATH DONE' "$EVIDENCE-returnpath/steps.txt" || { echo "the Return Path did not finish cleanly"; cat "$EVIDENCE-returnpath/steps.txt"; exit 1; }
cp "$BUILD/run.txt" "$EVIDENCE-returnpath/run.txt"; cp "$BUILD/build.txt" "$EVIDENCE-returnpath/build.txt"   # the runner's, outside the guest's sums
STEPS="$EVIDENCE-returnpath/steps.txt"
echo "== the record"; grep -E 'profile=|suite=|fips|exit=|gate_level|rogue|session opened|why not|job status' "$STEPS" | sed 's|^|  |'
for f in escrow-provision.json escrow-reprovision.json job.json audit-verify.json; do [ -s "$EVIDENCE-returnpath/$f" ] || { echo "the Return Path run has no $f"; exit 1; }; done
# The verdict (ADR 0030, 0031): the job EXACT on the H100, the rogue refused,
# the escrow provisioned and re-provisioned on the vTPM, the audit log
# verified under the suite. Under VG_FIPS=1 the record must also show every Go
# process on the certified module with enforcement on.
VERDICT_OK=1
grep -q 'gate_level=EXACT' "$STEPS" && grep -q 'rogue refused after' "$STEPS" && grep -q 'job status=succeeded' "$STEPS" \
  && grep -q 'escrow-provision exit=0' "$STEPS" && grep -q 'escrow re-provision exit=0' "$STEPS" && grep -q 'audit verify exit=0' "$STEPS" \
  && grep -q "sagvd signature_suite=$SIGSUITE " "$STEPS" && grep -q "audit suite=$SIGSUITE" "$STEPS" && grep -q "profile=$PROFILE" "$STEPS" || VERDICT_OK=0
if [ "$VG_FIPS" = 1 ]; then
  grep -q 'fips=1 GODEBUG=fips140=only' "$STEPS" && grep -q 'sagvd fips140 enabled=true enforced=true version=v1.0.0' "$STEPS" \
    && grep -q 'acp-compute fips140 enabled=true enforced=true version=v1.0.0' "$STEPS" \
    && [ "$(grep -c 'fips140=only module=v1.0.0 enforced=true' "$EVIDENCE-returnpath/versions.txt")" = 3 ] \
    && grep -q 'fips=1 GODEBUG=fips140=only' "$EVIDENCE/steps.txt" && grep -q 'fips140=only module=v1.0.0 enforced=true' "$EVIDENCE/versions.txt" || VERDICT_OK=0
fi
[ "$VERDICT_OK" = 1 ] || { echo "FAIL: the record lacks a mark (profile $PROFILE, signatures $SIGSUITE${VG_FIPS:+, VG_FIPS=1}); see $STEPS"; exit 1; }
OK=1
echo "PASS: the confidential GPU under $PROFILE (signatures $SIGSUITE)${VG_FIPS:+ on the certified module v1.0.0 with enforcement on, every Go process}: the 7B genome EXACT on the H100, the rogue refused, the escrow sealed to the vTPM, the audit log verified ($STAMP)"
echo "evidence: $EVIDENCE and $EVIDENCE-returnpath"
