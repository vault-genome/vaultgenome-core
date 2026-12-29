#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The release authority on Intel TDX: the drill of ../failover-tdx with the
# authority in a Trust Domain too. TDX gives a guest no sealing key of its
# own, so the escrow key is made in sagvd's process and sealed to the guest's
# vTPM under a policy that only this boot's PCRs satisfy (ADR 0022).
#
#   the primary    an n2d SEV-SNP guest (../gcp-failover/primary.sh). It
#                  fine-tunes Qwen2.5-0.5B, and the sentinel seals each
#                  generation with its key escrowed to the authority and
#                  attests every record with the chip. Then it is attacked and
#                  reports.
#   the authority  a c3 Trust Domain (authority-tdx.sh): `sagvd failover` as
#                  gcp-tdx. Its escrow key is sealed again once through the
#                  operator's recovery ceremony. Under a policy that pins the
#                  primary's chip and the standby it releases the key of the
#                  last trustworthy genome to the standby inside the VPC over
#                  mutual TLS.
#   the standby    another c3 Trust Domain
#                  (../failover-tdx/destination-tdx.sh): acp-bootstrap as
#                  gcp-tdx, with a TDX quote for each challenge, which the
#                  authority verifies to Intel's root with Intel's TCB info.
#                  It restores the genome, gates it through the door on its
#                  CPUs and signs its receipt with that evidence.
#
# What the machines hand each other goes through the run's private bucket: the
# authority's escrow key to the primary, its TLS files and token to the
# standby, the standby's identity back, the primary's outbox to both. This
# script builds, uploads, boots the three machines and writes every side's
# results to evidence/<stamp>/. It deletes the machines and the bucket, also
# after a failure, and judges the record (check.sh): it ends with 0 when it
# prints PASS, and with 4 when a machine may still run.
#
# Needs gcloud, signed in, Go and python3: an n2d-standard-8 and two
# c3-standard-4 for about 15 minutes.
#
# Usage: run.sh <gcp-project> [n2d-zone] [tdx-zone]
#        (europe-west4-a, us-central1-a)
set -euo pipefail
PROJECT="${1:?usage: run.sh <gcp-project> [n2d-zone] [tdx-zone]}"
ZONE="${2:-europe-west4-a}"
TDX_ZONE="${3:-us-central1-a}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
FAILOVER="$ROOT/scripts/hardware-test/gcp-failover"
TDX="$ROOT/scripts/hardware-test/failover-tdx"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
PRIMARY="vg-fota-primary-$LOW"
AUTHORITY="vg-fota-authority-$LOW"
STANDBY="vg-fota-tdx-$LOW"
BUCKET="$PROJECT-vg-fota-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
CREATED=0

cleanup() {
  # A machine that never booted has no zone file: run every step, whatever the one before returned.
  set +e
  if [ "$CREATED" = 1 ]; then
    echo "cleanup: deleting $PRIMARY, $AUTHORITY, $STANDBY and gs://$BUCKET"
    for n in "$PRIMARY" "$AUTHORITY" "$STANDBY"; do
      z="$(cat "$BUILD/zone.$n" 2>/dev/null)"; [ -n "$z" ] || continue
      gcloud compute instances delete "$n" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>"$BUILD/err" \
        || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $n may still run in $z; delete it by hand"; LEFT=1; }
    done
    drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  fi
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../end.sh
. "$HERE/../end.sh"
trap end EXIT
wait_marker() { # wait_marker <leg> <minutes>
  local deadline=$(( $(date +%s) + $2 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    for m in DONE FAILED; do gcloud storage ls "gs://$BUCKET/out/$1/$m" --project "$PROJECT" >/dev/null 2>&1 && { echo "$m"; return; }; done
    sleep 20
  done
  echo TIMEOUT
}

echo "build sagvd, acp-bootstrap, acpctl, keygen (linux/amd64); pack workers/genome"
( cd "$ROOT" && for b in sagvd acp-bootstrap acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples

echo "bucket gs://$BUCKET"
CREATED=1
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/sagvd" "$BUILD/acp-bootstrap" "$BUILD/acpctl" "$BUILD/keygen" "$BUILD/worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null
gcloud storage cp "$ROOT/test/corpus/sev-snp/chains/Milan.pem" "gs://$BUCKET/in/amd-milan-cert_chain.pem" --project "$PROJECT" >/dev/null

# n2d Milan capacity comes and goes by the zone: try them in rounds.
N2D_ZONES=("$ZONE" europe-west4-a europe-west4-b europe-west4-c us-central1-c us-central1-a us-central1-b us-east4-c)
TDX_ZONES=("$TDX_ZONE" us-central1-a us-central1-b us-central1-c europe-west4-a europe-west4-b)
zone_of() { cat "$BUILD/zone.$1" 2>/dev/null; }
boot() { # boot <name> <machine-type> <confidential type> <min cpu platform> <startup script> <zones...>
  local name="$1" mt="$2" cc="$3" cpu="$4" script="$5"; shift 5
  local z round
  for round in $(seq 1 20); do
    for z in "$@"; do
      echo "$z" > "$BUILD/zone.$name"   # before the call: one that fails can leave a machine
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" --machine-type "$mt" ${cpu:+--min-cpu-platform "$cpu"} \
          --confidential-compute-type "$cc" --maintenance-policy TERMINATE --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
          --boot-disk-size 40GB --scopes storage-rw --metadata "vg-bucket=$BUCKET" --metadata-from-file "vg-common=$FAILOVER/common.sh,startup-script=$script" >/dev/null 2>"$BUILD/boot.err"; then
        echo "$name in $z (round $round)"; return 0
      fi
      grep -q 'ZONE_RESOURCE_POOL_EXHAUSTED\|currently unavailable\|does not have enough resources' "$BUILD/boot.err" || { cat "$BUILD/boot.err"; return 1; }
      gcloud compute instances delete "$name" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>&1 || true
    done
    echo "round $round: no capacity for $name in any zone; waiting 90 s"; sleep 90
  done
  echo "no capacity for $name after 20 rounds"; return 1
}
echo "boot the AUTHORITY $AUTHORITY (TDX, escrow key in its vTPM), the PRIMARY $PRIMARY (SEV-SNP) and the STANDBY $STANDBY (TDX)"
boot "$AUTHORITY" c3-standard-4 TDX "" "$HERE/authority-tdx.sh" "${TDX_ZONES[@]}"
boot "$PRIMARY" n2d-standard-8 SEV_SNP "AMD Milan" "$FAILOVER/primary.sh" "${N2D_ZONES[@]}"
boot "$STANDBY" c3-standard-4 TDX "" "$TDX/destination-tdx.sh" "${TDX_ZONES[@]}"

echo "waiting for the primary (up to 45 min), the authority's failover (up to 30 min) and the standby's collection (up to 10 min)"
PRIMARY_RESULT=$(wait_marker primary 45); echo "primary: $PRIMARY_RESULT"
AUTHORITY_RESULT=$(wait_marker authority 30); echo "authority: $AUTHORITY_RESULT"
DEST_RESULT=$(wait_marker destination 10); echo "destination: $DEST_RESULT"

echo "collect"
mkdir -p "$EVIDENCE/primary" "$EVIDENCE/authority" "$EVIDENCE/destination"; RECORD="$EVIDENCE"
for leg in primary authority destination; do
  gcloud storage cp "gs://$BUCKET/out/$leg.tgz" "$BUILD/$leg.tgz" --project "$PROJECT" >/dev/null 2>&1 && tar -C "$EVIDENCE/$leg" -xzf "$BUILD/$leg.tgz" || echo "no $leg.tgz"
done
ls "$EVIDENCE"/*
[ "$PRIMARY_RESULT" = DONE ] || { echo "the primary did not finish cleanly"; exit 1; }
[ "$AUTHORITY_RESULT" = DONE ] || { echo "the authority did not finish the failover"; exit 1; }
[ "$DEST_RESULT" = DONE ] || { echo "the destination did not finish its collection"; exit 1; }
