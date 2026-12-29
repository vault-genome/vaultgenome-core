#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Two genuine quotes of an Intel TDX Trust Domain of Google Cloud, each over a
# nonce of the kit's own, and the documents with which a verifier judges them
# offline. The TDX verifier's tests read such a capture.
#
# The guest (cvm-tdx-capture.sh, its startup script) asks the kernel's
# configfs-tsm for the quotes and records what it sees of itself: the kernel,
# its messages, the device, the CPU flags. pcs_fetch.py then takes from
# Intel's PCS the TCB info for the quote's FMSPC, the QE identity, the root CA
# and the revocation lists. All of it goes to evidence/<stamp>/ and is public:
# a quote is a signed statement about the guest, and the rest is what Intel
# publishes. No key, seed or token is made. The VM and the bucket are deleted,
# also after a failure. The run ends with 4 when a machine may still run.
#
# Needs gcloud, signed in to a project with the Compute and Storage APIs on,
# python3 and a way to Intel's PCS: one c3-standard-4 for about 5 minutes.
#
# Usage: run.sh <project> [zone]     (us-central1-a unless given)
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone]}"
ZONE="${2:-us-central1-a}"
HERE="$(cd "$(dirname "$0")" && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
VM="vg-tdx-capture-$LOW"
BUCKET="$PROJECT-vg-tdx-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"

# shellcheck source-path=SCRIPTDIR source=../../drop.sh
. "$HERE/../../drop.sh"
cleanup() {
  cleaning "$HERE"
  echo "cleanup: deleting $VM and gs://$BUCKET"
  gcloud compute instances delete "$VM" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $VM may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  rm -rf "$BUILD"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT

echo "bucket gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null

echo "boot $VM (c3-standard-4, Intel TDX, $ZONE)"
gcloud compute instances create "$VM" --project "$PROJECT" --zone "$ZONE" \
  --machine-type c3-standard-4 --confidential-compute-type TDX --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 20GB \
  --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-stamp=$STAMP" \
  --metadata-from-file "startup-script=$HERE/cvm-tdx-capture.sh" >/dev/null

echo "waiting for the guest (up to 15 min)"
RESULT=TIMEOUT
for i in $(seq 1 45); do
  for m in DONE FAILED; do
    if gcloud storage ls "gs://$BUCKET/out/$m" --project "$PROJECT" >/dev/null 2>&1; then RESULT=$m; break 2; fi
  done
  sleep 20
done
echo "guest: $RESULT"
mkdir -p "$EVIDENCE"
gcloud storage cp "gs://$BUCKET/out/capture.tgz" "$BUILD/capture.tgz" --project "$PROJECT" >/dev/null 2>&1 && tar -C "$EVIDENCE" -xzf "$BUILD/capture.tgz" || true
ls "$EVIDENCE" || true
[ "$RESULT" = DONE ] || { echo "the capture did not finish cleanly"; exit 1; }

echo "Intel PCS artifacts for the quote (public): TCB info, QE identity, root CA, CRLs"
python3 "$HERE/pcs_fetch.py" "$EVIDENCE" || { echo "PCS fetch failed"; exit 1; }
echo "evidence: $EVIDENCE"
