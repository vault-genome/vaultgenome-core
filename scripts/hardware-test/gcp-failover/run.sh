#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A model leaves a machine under attack: two AMD SEV-SNP Confidential VMs of
# Google Cloud, and a failover from one to the other under the operator's
# signed policy.
#
#   1. The binaries are built for linux/amd64 and the worker (workers/genome)
#      packed.
#   2. The standby boots (standby.sh): the release authority and the
#      destination, on loopback TLS. It publishes its escrow key and watches a
#      copy of the primary's outbox under the signed policy.
#   3. The primary boots (primary.sh). It fine-tunes a model, the sentinel
#      seals each state with its key escrowed to the authority, and the outbox
#      is copied to a bucket. Then the machine is attacked: a tripwire fires,
#      the sentinel reports the compromise and exits.
#   4. The authority moves the last trustworthy genome to the standby, which
#      restores it, proves with its gate that the model works and signs a
#      receipt that the authority confirms.
#   5. The reports come back to evidence/<stamp>/. Both VMs and the bucket are
#      deleted, also after a failure.
#   6. The record is judged (check.sh). The run ends with 0 when it prints
#      PASS, and with 4 when a machine may still run.
#
# Both machines attest with their own chip. The genome's key crosses only in
# an escrow envelope, which the authority opens and wraps again to the
# standby's attested key of that handshake (ADR 0009, 0011, 0012).
#
# Needs gcloud, signed in, Go and python3: an n2d-standard-8 and an
# n2d-standard-4 for about 15 minutes.
#
# Usage: run.sh <project> [zone]     (us-central1-c unless given)
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone]}"
ZONE="${2:-us-central1-c}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
PRIMARY="vg-failover-primary-$LOW"
STANDBY="vg-failover-standby-$LOW"
BUCKET="$PROJECT-vg-failover-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
CHAIN="$ROOT/test/corpus/sev-snp/chains/Milan.pem"

cleanup() {
  echo "cleanup: deleting $PRIMARY, $STANDBY and gs://$BUCKET"
  for n in "$PRIMARY" "$STANDBY"; do
    gcloud compute instances delete "$n" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
      || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $n may still run; delete it by hand"; LEFT=1; }
  done
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../end.sh
. "$HERE/../end.sh"
trap end EXIT

# wait_for <leg> <minutes>: DONE, FAILED or TIMEOUT.
wait_for() {
  local deadline=$(( $(date +%s) + $2 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    for m in DONE FAILED; do
      if gcloud storage ls "gs://$BUCKET/out/$1/$m" --project "$PROJECT" >/dev/null 2>&1; then echo "$m"; return; fi
    done
    sleep 20
  done
  echo TIMEOUT
}

collect() {
  mkdir -p "$EVIDENCE/$1"; RECORD="$EVIDENCE"
  if gcloud storage cp "gs://$BUCKET/out/$1.tgz" "$BUILD/$1.tgz" --project "$PROJECT" >/dev/null 2>&1; then
    tar -C "$EVIDENCE/$1" -xzf "$BUILD/$1.tgz" || true
  fi
  ls "$EVIDENCE/$1" 2>/dev/null || true
}

echo "build sagvd, acp-bootstrap, acpctl, keygen, the thief (linux/amd64) and pack workers/genome"
( cd "$ROOT" && for b in sagvd acp-bootstrap acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/thief" ./scripts/hardware-test/gcp-failover/thief )
cp "$CHAIN" "$BUILD/amd-milan-cert_chain.pem"
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/sagvd" "$BUILD/acp-bootstrap" "$BUILD/acpctl" "$BUILD/keygen" "$BUILD/thief" \
  "$BUILD/amd-milan-cert_chain.pem" "$BUILD/worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null

boot() { # boot <name> <machine-type> <startup script>
  gcloud compute instances create "$1" --project "$PROJECT" --zone "$ZONE" \
    --machine-type "$2" --min-cpu-platform "AMD Milan" \
    --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
    --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 40GB \
    --scopes storage-rw --metadata "vg-bucket=$BUCKET" \
    --metadata-from-file "vg-common=$HERE/common.sh,startup-script=$3" >/dev/null
}

echo "boot $STANDBY (SEV-SNP authority + destination, $ZONE)"
boot "$STANDBY" n2d-standard-4 "$HERE/standby.sh"
echo "boot $PRIMARY (SEV-SNP workload + sentinel, $ZONE)"
boot "$PRIMARY" n2d-standard-8 "$HERE/primary.sh"

echo "waiting for the primary (up to 45 min)"
PRIMARY_RESULT=$(wait_for primary 45)
echo "primary: $PRIMARY_RESULT"
collect primary
gcloud compute instances delete "$PRIMARY" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>&1 || true

echo "waiting for the standby's failover (up to 20 min)"
STANDBY_RESULT=$(wait_for standby 20)
echo "standby: $STANDBY_RESULT"
collect standby

[ "$PRIMARY_RESULT" = DONE ] || { echo "the primary did not finish cleanly"; exit 1; }
[ "$STANDBY_RESULT" = DONE ] || { echo "the standby did not finish the failover"; exit 1; }
