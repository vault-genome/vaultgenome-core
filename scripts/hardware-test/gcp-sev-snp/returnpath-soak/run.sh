#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# One authority under load for hours on an AMD SEV-SNP Confidential VM of
# Google Cloud: sagvd at max_sessions=N serves N workers with 2N jobs in
# flight all the time, and the daemons are measured every minute.
#
# The run:
#   1. builds sagvd, acp-compute, acpctl and acp-keygen for linux/amd64;
#   2. puts them and the worker package (workers/genome) in a new private
#      bucket;
#   3. boots an n2d SEV-SNP VM whose startup script is cvm-returnpath-soak.sh;
#   4. waits for the results on the serial console and writes them to
#      evidence/<stamp>/ (summarize.py makes the percentiles of them);
#   5. deletes the VM and the bucket, also after a failure;
#   6. judges the record (check.sh). It ends with 0 when it prints PASS, and
#      with 4 when a machine may still run.
#
# Needs gcloud, signed in to a project with the Compute and Storage APIs on, Go
# and python3: one n2d-standard-8 for the soak and about 15 minutes more.
#
# Usage: run.sh <project> [zone]     (us-central1-c unless given)
#   VG_WORKERS=<N>         the workers, 3 unless set
#   VG_SOAK_MINUTES=<m>    the length of the soak, 60 unless set
#   VG_MACHINE=<type>      the machine type, n2d-standard-8 unless set: the
#                          workers restore on the CPU and share its cores
#   VG_SEGMENT_EVENTS=<n>  closes the audit log into segments of n events (ADR
#                          0027); 0, off, unless set
#   VG_RETAIN_SECONDS=<s>  lets finished jobs expire after s seconds (ADR 0027);
#                          0, off, unless set
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone]}"
ZONE="${2:-us-central1-c}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../../redact-record.py"
ROOT="$(cd "$HERE/../../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="vg-rp-soak-$(echo "$STAMP" | tr 'A-Z' 'a-z')"
BUCKET="$PROJECT-vg-soak-$(echo "$STAMP" | tr 'A-Z' 'a-z')"
BUILD="$(mktemp -d)"

cleanup() {
  echo "cleanup: deleting $NAME and gs://$BUCKET"
  gcloud compute instances delete "$NAME" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $NAME may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../../end.sh
. "$HERE/../../end.sh"
trap end EXIT

echo "build (linux/amd64)"
( cd "$ROOT" && for b in sagvd acp-compute acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
( cd "$ROOT/workers" && COPYFILE_DISABLE=1 tar czf "$BUILD/genome-worker.tgz" --no-xattrs --exclude '__pycache__' --exclude '.pytest_cache' genome )

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD"/* "gs://$BUCKET/e2e/" --project "$PROJECT" >/dev/null

echo "boot $NAME (SEV-SNP, $ZONE)"
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --machine-type "${VG_MACHINE:-n2d-standard-8}" --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 20GB \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET,vg-workers=${VG_WORKERS:-3},vg-soak-minutes=${VG_SOAK_MINUTES:-60},vg-segment-events=${VG_SEGMENT_EVENTS:-0},vg-retain-seconds=${VG_RETAIN_SECONDS:-0}" \
  --metadata-from-file "startup-script=$HERE/cvm-returnpath-soak.sh" >/dev/null

echo "waiting for results on the serial console (the soak plus 30 min)"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/returnpath-soak}"
mkdir -p "$RAW_DIR"
SERIAL="$RAW_DIR/serial-$STAMP.txt"
for _ in $(seq 1 $(( (${VG_SOAK_MINUTES:-60} + 30) * 2 ))); do
  sleep 30
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===E2E-END===" "$SERIAL" && break
done
grep -q "===E2E-END===" "$SERIAL" || { echo "no results after the soak plus 30 minutes"; tail -40 "$SERIAL"; exit 1; }
echo "serial capture: $SERIAL ($(shasum -a 256 "$SERIAL" | cut -d' ' -f1))"

DECODED="$("$HERE/../returnpath-e2e/decode-results.sh" "$SERIAL" "$HERE/evidence")"; echo "$DECODED"
RECORD="${DECODED##* -> }"
