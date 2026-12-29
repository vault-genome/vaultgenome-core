#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The Return Path on a host with no route to the world.
#
# The run:
#   1. creates a firewall rule that denies all egress to a network tag of
#      its own, and boots one Confidential VM without the tag
#      (cvm-airgap.sh is its startup script);
#   2. connected, the guest fills its verifiers' caches (`acpctl tee
#      prefetch`) and prints ===AIRGAP-READY=== on its serial console;
#   3. adds the tag. The guest waits until the chip maker's service stops
#      answering, then runs the handshake, a gate job and the audit log's
#      check from the caches alone. With the caches wiped the handshake must
#      be refused; with the caches back from a copy a job is gated again;
#   4. writes the results to evidence/<stamp>/, with the runner's own marks
#      (when the tag was added, what the firewall rule says) beside them;
#   5. deletes the VM, the bucket and the rule, also after a failure;
#   6. judges the record (check.sh). It ends with 0 when it prints PASS, and
#      with 4 when a machine may still run.
#
# Needs gcloud, signed in to a project where you may create a firewall rule
# on the default network, Go, git and python3: one n2d-standard-4 (SEV-SNP)
# for about 6 minutes.
#
# Usage: run.sh <project> [zone]     (us-central1-c unless given)
#   VG_TEE=tdx            an Intel TDX Trust Domain instead, a c3-standard-4
#                         in us-central1-a unless given: the caches are then
#                         documents of Intel's PCS
#   VG_RELEASE_TAG=<tag>  that release is verified on the guest too, with no
#                         route: every signed file from its Sigstore bundle
#                         with --trusted-root. Two forms of the check that
#                         need a route fail beside it. Needs gh
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone]}"
TEE="${VG_TEE:-sev-snp}"
RELEASE="${VG_RELEASE_TAG:-}"
case "$TEE" in
  sev-snp) ZONE="${2:-us-central1-c}"; MACHINE=(--machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" --confidential-compute-type SEV_SNP); LABEL="SEV-SNP";;
  tdx)     ZONE="${2:-us-central1-a}"; MACHINE=(--machine-type c3-standard-4 --confidential-compute-type TDX); LABEL="Intel TDX";;
  *) echo "VG_TEE must be sev-snp or tdx"; exit 2;;
esac
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../redact-record.py"
ROOT="$(cd "$HERE/../../.." && pwd)"
RP="$ROOT/scripts/hardware-test/gcp-sev-snp/returnpath-e2e"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
NAME="vg-airgap-$TEE-$LOW"
BUCKET="$PROJECT-vg-airgap-$LOW"
TAG="vg-airgap-$LOW"
RULE="vg-airgap-deny-egress-$LOW"
BUILD="$(mktemp -d)"
RUNNER="$BUILD/runner-timeline.txt"
now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ 2>/dev/null || python3 -c 'import datetime; print(datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f000Z"))'; }
mark() { echo "$1=$(now)" | tee -a "$RUNNER"; }

cleanup() {
  echo "cleanup: deleting $NAME, gs://$BUCKET and the firewall rule $RULE"
  gcloud compute instances delete "$NAME" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $NAME may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  # The rule's deletion is refused while the tagged instance still exists
  # (its deletion takes some 30 s to land): wait for the instance to be
  # gone, then delete the rule.
  for _ in $(seq 1 30); do
    gcloud compute instances describe "$NAME" --project "$PROJECT" --zone "$ZONE" >/dev/null 2>&1 || break
    sleep 5
  done
  DROP_TRIES=6 drop "the rule $RULE" gcloud compute firewall-rules delete "$RULE" --project "$PROJECT" --quiet
  rm -rf "$BUILD"
}
# shellcheck source-path=SCRIPTDIR source=../end.sh
. "$HERE/../end.sh"
trap end EXIT

echo "build (linux/amd64)"
( cd "$ROOT" && for b in sagvd acp-compute acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
( cd "$ROOT/workers" && COPYFILE_DISABLE=1 tar czf "$BUILD/genome-worker.tgz" --no-xattrs --exclude '__pycache__' --exclude '.pytest_cache' genome )
( cd "$BUILD" && shasum -a 256 sagvd acp-compute acpctl keygen genome-worker.tgz ) > "$BUILD/inputs.sha256"

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD"/sagvd "$BUILD"/acp-compute "$BUILD"/acpctl "$BUILD"/keygen "$BUILD"/genome-worker.tgz "gs://$BUCKET/e2e/" --project "$PROJECT" >/dev/null
if [ -n "$RELEASE" ]; then
  echo "release $RELEASE: its assets to the bucket, for the guest's offline verification"
  mkdir -p "$BUILD/release"
  gh release download "$RELEASE" --repo vault-genome/vaultgenome-core --dir "$BUILD/release" >/dev/null
  ( cd "$BUILD/release" && shasum -a 256 -- * ) > "$BUILD/release.sha256"
  gcloud storage cp "$BUILD/release"/* "gs://$BUCKET/release/" --project "$PROJECT" >/dev/null
  echo "  $(ls "$BUILD/release" | wc -l | tr -d ' ') assets"
fi

echo "firewall rule $RULE: deny all egress from instances tagged $TAG (priority 100)"
gcloud compute firewall-rules create "$RULE" --project "$PROJECT" --network default \
  --direction EGRESS --action DENY --rules all --destination-ranges 0.0.0.0/0 \
  --target-tags "$TAG" --priority 100 \
  --description "vaultgenome air-gap drill $STAMP: no egress for the tagged guest" >/dev/null
gcloud compute firewall-rules describe "$RULE" --project "$PROJECT" --format=json > "$BUILD/firewall-rule.json"

echo "boot $NAME ($LABEL, $ZONE), not yet tagged"
mark vm_create_issued
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  "${MACHINE[@]}" --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 20GB \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET,vg-tag=$TAG,vg-tee=$TEE,vg-release=$RELEASE" \
  --metadata-from-file "startup-script=$HERE/cvm-airgap.sh" >/dev/null
mark vm_created

RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/air-gap}"
mkdir -p "$RAW_DIR"
SERIAL="$RAW_DIR/serial-$STAMP.txt"
echo "waiting for the guest to fill its caches and say ===AIRGAP-READY=== (up to 15 min)"
for _ in $(seq 1 90); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===AIRGAP-READY===" "$SERIAL" && break
done
grep -q "===AIRGAP-READY===" "$SERIAL" || { echo "the guest never said it was ready"; tail -40 "$SERIAL"; exit 1; }
mark guest_ready
echo "cutting egress: adding the tag $TAG to $NAME"
gcloud compute instances add-tags "$NAME" --project "$PROJECT" --zone "$ZONE" --tags "$TAG" >/dev/null
mark tag_added
gcloud compute instances describe "$NAME" --project "$PROJECT" --zone "$ZONE" --format='value(tags.items)' > "$BUILD/instance-tags.txt"
echo "instance tags now: $(cat "$BUILD/instance-tags.txt")"

echo "waiting for results on the serial console (up to 25 min)"
for _ in $(seq 1 150); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===E2E-END===" "$SERIAL" && break
done
grep -q "===E2E-END===" "$SERIAL" || { echo "no results after 25 minutes"; tail -40 "$SERIAL"; exit 1; }
mark results_seen
echo "serial capture: $SERIAL ($(shasum -a 256 "$SERIAL" | cut -d' ' -f1))"

DECODED="$("$RP/decode-results.sh" "$SERIAL" "$HERE/evidence")"; echo "$DECODED"
RECORD="${DECODED##* -> }"
cp "$RUNNER" "$RECORD/runner-timeline.txt"
cp "$BUILD/firewall-rule.json" "$BUILD/instance-tags.txt" "$RECORD/"
cp "$BUILD/inputs.sha256" "$RECORD/inputs.built.sha256"
[ -z "$RELEASE" ] || cp "$BUILD/release.sha256" "$RECORD/release-assets.sha256"
{ echo "tree $(git -C "$ROOT" rev-parse --short HEAD)"; echo "stamp $STAMP"; echo "tee $TEE"; echo "zone $ZONE"; echo "firewall_rule $RULE"; echo "tag $TAG"; echo "release ${RELEASE:-none}"; } > "$RECORD/run.txt"
