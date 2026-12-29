#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A genome's key released to a machine that proves its chip, on an AMD SEV-SNP
# Confidential VM of Google Cloud: the chip attests, the authority verifies the
# report and gives the key, the genome is restored, and the chip signs the
# receipt. Three releases that must be refused follow.
#
# The run:
#   1. builds sagvd, acp-bootstrap, acpctl and acp-keygen for linux/amd64;
#   2. puts them and the AMD Milan chain in a new private bucket;
#   3. boots an n2d SEV-SNP VM whose startup script is cvm-keyrelease.sh;
#   4. waits for the results on the serial console, writes them to
#      evidence/<stamp>/ and judges them: it ends with 0 when it prints PASS;
#   5. deletes the VM and the bucket, also after a failure. The run ends with
#      4 when a machine may still run.
#
# Needs gcloud, signed in to a project with the Compute and Storage APIs on,
# Go, git and python3: one n2d-standard-2 for about 10 minutes.
#
# Usage: run.sh <project> [zone] [profile]
#   zone               us-central1-b unless given
#   profile            general, the default, fips or cnsa (ADR 0029): both
#                      daemons run under it
#   VG_FIPS=1          the certified Go Cryptographic Module, enforced (below)
#   VG_SIGSUITE=<name> the signature suite (below)
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [zone] [profile]}"
ZONE="${2:-us-central1-b}"
PROFILE="${3:-general}"
case "$PROFILE" in general|fips|cnsa) ;; *) echo "profile must be general, fips or cnsa; got $PROFILE"; exit 2;; esac
# VG_FIPS=1 (ADR 0030): the binaries are built on the certified Go
# Cryptographic Module (GOFIPS140=v1.0.0), and the guest's daemons run under
# GODEBUG=fips140=only, in which a call to a service that is not approved
# fails. So a run that passes shows that the product called approved services
# alone. general is refused at the start: its first suite is X25519, which
# enforcement does not let through.
VG_FIPS="${VG_FIPS:-}"
if [ "$VG_FIPS" = 1 ]; then
  [ "$PROFILE" != general ] || { echo "VG_FIPS=1 needs the fips or cnsa profile: general's first suite is X25519, unavailable under enforcement"; exit 2; }
  export GOFIPS140=v1.0.0
fi
# The signature suite (ADR 0031) is the profile's own: ed25519 under general
# and fips, ecdsa-p384-sha384 under cnsa. VG_SIGSUITE names another that the
# profile accepts, such as ecdsa-p384-sha384 under fips for a bank held to X9.
# The guest makes every key under it and names it in every configuration.
case "$PROFILE" in cnsa) SIGSUITE_DEFAULT=ecdsa-p384-sha384;; *) SIGSUITE_DEFAULT=ed25519;; esac
SIGSUITE="${VG_SIGSUITE:-$SIGSUITE_DEFAULT}"
case "$SIGSUITE" in ed25519|ecdsa-p384-sha384|ml-dsa-87) ;; *) echo "VG_SIGSUITE must be ed25519, ecdsa-p384-sha384 or ml-dsa-87; got $SIGSUITE"; exit 2;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../../redact-record.py"
ROOT="$(cd "$HERE/../../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="vg-keyrelease-$(echo "$STAMP" | tr 'A-Z' 'a-z')"
BUCKET="$PROJECT-vg-e2e-$(echo "$STAMP" | tr 'A-Z' 'a-z')"
BUILD="$(mktemp -d)"
CHAIN="$ROOT/test/corpus/sev-snp/chains/Milan.pem"

# shellcheck source-path=SCRIPTDIR source=../../drop.sh
. "$HERE/../../drop.sh"
cleanup() {
  cleaning "$HERE"
  echo "cleanup: deleting $NAME and gs://$BUCKET"
  gcloud compute instances delete "$NAME" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $NAME may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
  rm -rf "$BUILD"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT

echo "build (linux/amd64)"
# The binaries are built from a clean checkout of HEAD when no tracked file is
# changed. The records that other kits write into the tree are untracked files,
# and Go would stamp the binaries as modified because of them. A tree with a
# changed tracked file is built as it stands, and stamped so.
SRC="$ROOT"
if [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]; then
  SRC="$BUILD/src"; git -C "$ROOT" worktree add -q --detach "$SRC" HEAD
fi
( cd "$SRC" && for b in sagvd acp-bootstrap acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done )
( cd "$SRC" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen )
[ "$SRC" = "$ROOT" ] || git -C "$ROOT" worktree remove --force "$SRC"
cp "$CHAIN" "$BUILD/amd-milan-cert_chain.pem"

echo "upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD"/* "gs://$BUCKET/e2e/" --project "$PROJECT" >/dev/null

echo "boot $NAME (SEV-SNP, $ZONE)"
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --machine-type n2d-standard-2 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET,vg-profile=$PROFILE,vg-fips=${VG_FIPS:-0},vg-sigsuite=$SIGSUITE,vg-stamp=$STAMP" \
  --metadata-from-file "startup-script=$HERE/cvm-keyrelease.sh" >/dev/null

echo "waiting for results on the serial console (up to 15 min)"
# The raw console capture (the whole boot log) is saved before anything is
# deleted, so a decoding failure never loses a run. It stays outside the
# repository; the decoded results under evidence/ are the run's record.
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/keyrelease-e2e}"
mkdir -p "$RAW_DIR"
SERIAL="$RAW_DIR/serial-$STAMP.txt"
for _ in $(seq 1 90); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===E2E-END===" "$SERIAL" && break
done
grep -q "===E2E-END===" "$SERIAL" || { echo "no results after 15 minutes"; tail -40 "$SERIAL"; exit 1; }
echo "serial capture: $SERIAL ($(shasum -a 256 "$SERIAL" | cut -d' ' -f1))"

DECODED="$("$HERE/decode-results.sh" "$SERIAL" "$HERE/evidence")"; echo "$DECODED"

# The run's verdict: the release under the profile's suite, the restore
# confirmed, the two refusals, the audit log verified. The guest's record
# is the one decode-results named (runs may overlap).
GUEST="$HERE/evidence/$(printf '%s\n' "$DECODED" | sed -n 's/^decoded \([^:]*\):.*/\1/p' | tail -1)"
STEPS="$GUEST/steps.txt"
[ -s "$STEPS" ] || { echo "FAIL: no steps.txt under $GUEST"; exit 1; }
grep -E 'profile=|suite=|exit=|^chip |^floor ' "$STEPS" | sed 's|^|  |'
case "$PROFILE" in general) WANT=hpke-x25519-v2;; fips) WANT=hpke-p384-v2;; cnsa) WANT=hpke-mlkem1024-p384-v2;; esac
FIPS_OK=1
if [ "$VG_FIPS" = 1 ]; then
  # The record must say it: both daemons on the certified module with
  # enforcement on (their version lines and their identities), and the
  # runner's note of what it built. build.txt is the runner's, outside the
  # guest's sums.
  for b in sagvd acp-bootstrap acpctl keygen; do echo "$b: $(go version -m "$BUILD/$b" | awk '$1=="build" && ($2 ~ /^GOFIPS140=/ || $2 ~ /^vcs.revision=/) {printf "%s ", $2}')"; done > "$GUEST/build.txt"
  grep -E 'fips=|fips140' "$STEPS" "$GUEST/versions.txt" | sed 's|^|  |'
  [ "$(grep -c 'fips140=only module=v1.0.0 enforced=true' "$GUEST/versions.txt")" = 2 ] || FIPS_OK=0
  grep -q 'sagvd fips140 enabled=true enforced=true version=v1.0.0' "$STEPS" && grep -q 'destination fips140 enabled=true enforced=true version=v1.0.0' "$STEPS" || FIPS_OK=0
fi
# The signature suite on the record (ADR 0031): the authority signs under
# it, the destination accepts it, the audit log verifies under it.
SIG_OK=1
grep -q "sagvd signature_suite=$SIGSUITE " "$STEPS" && grep -q "sagvd authority_signature_suite=$SIGSUITE audit_signature_suite=$SIGSUITE" "$STEPS" \
  && grep -E "^destination signature_suites=.*\b$SIGSUITE\b" "$STEPS" >/dev/null && grep -q "audit suite=$SIGSUITE" "$STEPS" || SIG_OK=0
grep -q "release exit=0" "$STEPS" && grep -q "release suite=$WANT" "$STEPS" && grep -q "release profile=$PROFILE" "$STEPS" \
  && grep -q "confirm exit=0" "$STEPS" && grep -q "verify exit=0" "$STEPS" \
  && grep -qx "unlisted exit=1" "$STEPS" && grep -qx "stopped exit=1" "$STEPS" && grep -q "audit verify exit=0" "$STEPS" && [ "$FIPS_OK" = 1 ] && [ "$SIG_OK" = 1 ] \
  && grep -q "^chip product=" "$STEPS" && grep -qx "floor exit=1" "$STEPS" && grep -q "reason=TCB floor: " "$STEPS" && grep -q "denied_on_record=1" "$STEPS" \
  && echo "PASS: key release under $PROFILE ($WANT; signatures $SIGSUITE)${VG_FIPS:+ on the certified module v1.0.0 with enforcement on}, restore confirmed, refusals refused (the allow-list, the stop, the TCB floor one above the chip), audit verified ($(basename "$GUEST"))" \
  || { echo "FAIL: see $STEPS${VG_FIPS:+ (VG_FIPS=1: the record must show the certified module with enforcement on)} (signature suite $SIGSUITE must be on the record: SIG_OK=$SIG_OK)"; exit 1; }
