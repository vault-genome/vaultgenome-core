#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The integer door gives the same bytes on a CPU and on a GPU.
#
# The run:
#   1. builds acpctl for linux/amd64, packs workers/genome and puts both in
#      a new private bucket;
#   2. boots one g2-standard-8 (an NVIDIA L4 with 24 GB, 8 vCPU) from the
#      Deep Learning VM image, in the first of fifteen zones that has one.
#      A project's quota is one L4 for each region, so five regions are
#      tried;
#   3. on it (l4-integer.sh) makes two genomes: one of 0.5B on the CPU,
#      whose integer references the L4 must give byte for byte, and one of
#      7B on the L4, whose references the CPU must give. The gate's three
#      doors run on the L4 at zero tolerance: the float doors fail across
#      devices (VERIFIABLE-CLAIMS C6), the integer door opens EXACT;
#   4. brings the results back to evidence/<stamp>/. The adapters, the
#      secret part of the genomes, never leave the VM;
#   5. deletes the VM and the bucket, also after a failure;
#   6. judges the record (check.sh). It ends with 0 when it prints PASS, and
#      with 4 when a machine may still run.
#
# Needs gcloud, signed in to a project with a quota of one L4, Go and
# python3: about 20 minutes once a zone has a machine free.
#
# Usage: run.sh <gcp-project>
set -euo pipefail
PROJECT="${1:?usage: run.sh <project>}"
ZONES=(us-central1-a us-central1-b us-central1-c us-east1-b us-east1-c us-east1-d us-east4-a us-east4-b us-east4-c us-west1-a us-west1-b us-west1-c europe-west4-a europe-west4-b europe-west4-c)
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
GPU="vg-int-l4-$LOW"
BUCKET="$PROJECT-vg-int-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
GPU_ZONE=""

# gone <zone>: deletes the VM there, and says so when it may still be there.
gone() {
  gcloud compute instances delete "$GPU" --project "$PROJECT" --zone "$1" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $GPU may still run in $1; delete it by hand"; LEFT=1; }
}
cleanup() {
  echo "cleanup: deleting $GPU and gs://$BUCKET"
  [ -z "$GPU_ZONE" ] || gone "$GPU_ZONE"
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../end.sh
. "$HERE/../end.sh"
trap end EXIT

wait_for() { # wait_for <minutes>
  local deadline=$(( $(date +%s) + $1 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    for m in DONE FAILED; do
      if gcloud storage ls "gs://$BUCKET/out/gpu/$m" --project "$PROJECT" >/dev/null 2>&1; then echo "$m"; return; fi
    done
    sleep 30
  done
  echo TIMEOUT
}

echo "build acpctl (linux/amd64) and pack workers/genome"
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/acpctl" ./cmd/acpctl )
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/acpctl" "$BUILD/worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null

# L4 capacity comes and goes by the minute: try the zones in rounds, a
# minute apart, for up to half an hour.
BOOTED=0
for round in $(seq 1 30); do
  for z in "${ZONES[@]}"; do
    echo "boot $GPU (g2-standard-8, L4, $z, round $round)"
    GPU_ZONE="$z"   # before the call: one that is cut off can leave a machine
    if gcloud compute instances create "$GPU" --project "$PROJECT" --zone "$z" \
        --machine-type g2-standard-8 --maintenance-policy TERMINATE \
        --image-family common-cu129-ubuntu-2404-nvidia-580 --image-project deeplearning-platform-release \
        --boot-disk-size 150GB --scopes storage-rw \
        --metadata "vg-bucket=$BUCKET,install-nvidia-driver=True" \
        --metadata-from-file "vg-common=$HERE/common.sh,startup-script=$HERE/l4-integer.sh" >/dev/null 2>"$BUILD/gpu-create.err"; then
      BOOTED=1; break 2
    fi
    grep -oE "ZONE_RESOURCE_POOL_EXHAUSTED[A-Z_]*|QUOTA_EXCEEDED|currently unavailable|[A-Z_]*quota[a-z ]*" "$BUILD/gpu-create.err" | head -1 || true
    grep -q "QUOTA_EXCEEDED\|quota" "$BUILD/gpu-create.err" && { echo "quota, not capacity:"; cat "$BUILD/gpu-create.err"; exit 1; }
    gone "$z"
  done
  sleep 60
done
[ "$BOOTED" = 1 ] || { echo "no L4 capacity in any zone after 30 rounds"; cat "$BUILD/gpu-create.err"; exit 1; }

echo "waiting for the run (up to 110 min)"
RESULT=$(wait_for 110)
echo "gpu: $RESULT"
mkdir -p "$EVIDENCE"; RECORD="$EVIDENCE"
gcloud storage cp "gs://$BUCKET/out/gpu/*" "$EVIDENCE/" --project "$PROJECT" >/dev/null 2>&1 || true
rm -f "$EVIDENCE/DONE" "$EVIDENCE/FAILED"
ls "$EVIDENCE"
[ "$RESULT" = DONE ] || { echo "the run did not finish cleanly"; exit 1; }
