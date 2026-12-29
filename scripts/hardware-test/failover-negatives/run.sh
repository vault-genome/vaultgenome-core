#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# One attack, eight policies, seven refusals: the machines of ../gcp-failover,
# and an authority that is asked eight times. It must refuse seven policies,
# each for its own reason, and carry out one: a move to the newest state whose
# bytes match the sentinel's signed record.
#
#   the primary  an n2d SEV-SNP guest (../gcp-failover/primary.sh). It
#                fine-tunes Qwen2.5-0.5B, the sentinel seals two generations
#                with the chip's report on every record, and then it is
#                attacked and reports.
#   the standby  an n2d SEV-SNP guest (standby-negatives.sh) with the release
#                authority, `sagvd failover`, and the destination,
#                acp-bootstrap, on loopback TLS. Against the one compromise
#                report it runs, in this order:
#                  1. a policy that expired while the authority watched
#                  2. a policy whose bound on lost state the genome misses
#                  3. a policy whose quarantine covers every genome
#                  4. a good policy under an operator's stop
#                  5. a policy that pins another machine as the standby
#                  6. a good policy, with the newest bundle damaged in the
#                     copy: the one move, to the generation before
#                  7. the spent policy again
#                  8. a policy signed by a stranger
#                It stops at the first answer that is not the expected one.
#
# This script builds, uploads, boots both machines and writes both sides'
# results to evidence/<stamp>/. It deletes the machines and the bucket, also
# after a failure, and judges the record (check.sh): it ends with 0 when it
# prints PASS, and with 4 when a machine may still run.
#
# Needs gcloud, signed in, Go and python3: an n2d-standard-8 and an
# n2d-standard-4 for about 13 minutes.
#
# Usage: run.sh <gcp-project> [zone]     (europe-west4-a unless given)
set -euo pipefail
PROJECT="${1:?usage: run.sh <gcp-project> [zone]}"
ZONE="${2:-europe-west4-a}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
FAILOVER="$ROOT/scripts/hardware-test/gcp-failover"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
PRIMARY="vg-neg-primary-$LOW"
STANDBY="vg-neg-standby-$LOW"
BUCKET="$PROJECT-vg-neg-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
CREATED=0

cleanup() {
  # A machine that never booted has no zone file: run every step, whatever the one before returned.
  set +e
  if [ "$CREATED" = 1 ]; then
    echo "cleanup: deleting $PRIMARY, $STANDBY and gs://$BUCKET"
    for n in "$PRIMARY" "$STANDBY"; do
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
collect() { # collect <leg>
  mkdir -p "$EVIDENCE/$1"; RECORD="$EVIDENCE"
  gcloud storage cp "gs://$BUCKET/out/$1.tgz" "$BUILD/$1.tgz" --project "$PROJECT" >/dev/null 2>&1 && tar -C "$EVIDENCE/$1" -xzf "$BUILD/$1.tgz" || echo "no $1.tgz"
  ls "$EVIDENCE/$1" 2>/dev/null || true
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
ZONES=("$ZONE" europe-west4-a europe-west4-b europe-west4-c us-central1-c us-central1-a us-central1-b us-east4-c)
boot() { # boot <name> <machine-type> <startup script> <zones...>
  local name="$1" mt="$2" script="$3"; shift 3
  local z round
  for round in $(seq 1 20); do
    for z in "$@"; do
      echo "$z" > "$BUILD/zone.$name"   # before the call: one that fails can leave a machine
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" --machine-type "$mt" --min-cpu-platform "AMD Milan" \
          --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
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
echo "boot the STANDBY $STANDBY (SEV-SNP authority + destination) and the PRIMARY $PRIMARY (SEV-SNP workload + sentinel)"
boot "$STANDBY" n2d-standard-4 "$HERE/standby-negatives.sh" "${ZONES[@]}"
boot "$PRIMARY" n2d-standard-8 "$FAILOVER/primary.sh" "${ZONES[@]}"

echo "waiting for the primary (up to 45 min) and the standby's eight runs (up to 30 min)"
PRIMARY_RESULT=$(wait_marker primary 45); echo "primary: $PRIMARY_RESULT"
STANDBY_RESULT=$(wait_marker standby 30); echo "standby: $STANDBY_RESULT"

echo "collect"
collect primary
collect standby
[ "$PRIMARY_RESULT" = DONE ] || { echo "the primary did not finish cleanly"; exit 1; }
[ "$STANDBY_RESULT" = DONE ] || { echo "the standby did not finish its runs"; exit 1; }
