#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What the chip and what the vTPM of a Google Cloud SEV-SNP guest say of its
# boot, over four boots of one Confidential VM (cvm-boot-chain.sh):
#
#   A  the image's first boot: captured;
#   B  the same kernel: captured; a text sealed with the chip's derived key and
#      with the vTPM under three PCR selections (probe/main.go); the product's
#      producer, verifier and sealer (probe/product.go);
#   C  the same kernel again: captured; every seal opened;
#   D  another kernel: captured; every seal opened.
#
# It shows that the chip's launch measurement and its sealing key do not change
# with the guest's kernel, and that what the vTPM says does.
#
# The run builds the probe for linux/amd64, puts it in a new private bucket,
# boots the VM and reads its serial console as it grows, each time from where
# the last read ended, so no boot's output scrolls away. It writes the four
# captures and run.txt to evidence/<stamp>/ and deletes the VM and the bucket,
# also after a failure. It ends with 0 when all twelve checks of run.txt pass,
# and with 4 when a machine may still run.
#
# Needs gcloud, signed in, Go, git and python3: one n2d-standard-4 for about 15
# minutes.
#
# Usage: run.sh <project> [zone]     (us-central1-c unless given)
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone]}"
ZONE="${2:-us-central1-c}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../../redact-record.py"
ROOT="$(cd "$HERE/../../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOWER="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
NAME="vg-bootchain-$LOWER"
BUCKET="$PROJECT-vg-bc-$LOWER"
BUILD="$(mktemp -d)"
EVID="$HERE/evidence/$STAMP"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/boot-chain}"
SERIAL="$RAW_DIR/serial-$STAMP.txt"

# shellcheck source-path=SCRIPTDIR source=../../drop.sh
. "$HERE/../../drop.sh"
cleanup() {
  cleaning "$HERE"
  echo "cleanup: deleting $NAME and gs://$BUCKET"
  gcloud compute instances delete "$NAME" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $NAME may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  rm -rf "$BUILD"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT

echo "build the probe (linux/amd64) from $(git -C "$ROOT" rev-parse --short HEAD)"
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/probe" ./scripts/hardware-test/gcp-sev-snp/boot-chain/probe )

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/probe" "gs://$BUCKET/bc/probe" --project "$PROJECT" >/dev/null

echo "boot $NAME (SEV-SNP with a vTPM, $ZONE)"
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 20GB --shielded-vtpm --shielded-integrity-monitoring \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET,vg-stamp=$STAMP" \
  --metadata-from-file "startup-script=$HERE/cvm-boot-chain.sh" >/dev/null

mkdir -p "$RAW_DIR" "$EVID"
gcloud compute instances describe "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --format 'yaml(machineType.basename(),cpuPlatform,confidentialInstanceConfig,shieldedInstanceConfig,scheduling.onHostMaintenance)' > "$EVID/instance.yaml"

echo "waiting for four boots on the serial console (up to 60 min)"
: > "$SERIAL"
NEXT=0
for _ in $(seq 1 360); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" --start "$NEXT" 2> "$BUILD/chunk.err" | python3 "$REDACT" --stream > "$BUILD/chunk" || continue
  cat "$BUILD/chunk" >> "$SERIAL"
  N="$(sed -n 's/.*--start=\([0-9][0-9]*\).*/\1/p' "$BUILD/chunk.err" | tail -1)"
  [ -n "$N" ] && NEXT="$N"
  grep -q "===VGBC-DONE===" "$SERIAL" && break
done
echo "serial capture: $(printf '%s' "$SERIAL" | sed "s|^$HOME/|~/|") ($(shasum -a 256 "$SERIAL" | cut -d' ' -f1))"

"$HERE/decode.sh" "$SERIAL" "$EVID"
cat "$EVID/run.txt"
grep -q "===VGBC-DONE===" "$SERIAL" || { echo "FAIL: the fourth boot never finished"; exit 1; }
grep -qx 'RESULT: PASS' "$EVID/run.txt" || exit 1
