#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# full-test-run.sh: run the GCP SEV-SNP kit on one Confidential VM, from your
# computer.
#
# It makes the VM with Terraform (../terraform), copies the scripts of
# ../scripts and acpctl to it, and runs them there: a report is read from the
# chip, a model is sealed, opened and asked, and a report over the manifest of
# what was sealed is verified to AMD's root. It downloads the record to
# ../terraform and destroys the VM. A step that fails ends the run, and its
# exit code is the run's: what the VM holds by then is downloaded, and the VM
# is destroyed all the same. When AMD's key service cannot be reached, the
# steps go on and the run ends with 2: the record then waits for
# ../scripts/02c-deferred-vcek-fetch.sh.
#
# Needs gcloud, signed in, and terraform. These variables are read:
#   TF_VAR_project_id=<project>   required
#   ACPCTL=<file>                 acpctl for Linux; default bin/acpctl of the tree
#   ZONES="<zone> <zone> ..."     zones to try in turn; the default is below
#   TF_VAR_zone=<zone>            one zone and no other
#   VG_KEEP_ON_FAILURE=1          leaves the VM of a failed run for a look

set -euo pipefail

KIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ACPCTL="${ACPCTL:-$KIT_DIR/../../../bin/acpctl}"

if [ ! -x "$ACPCTL" ]; then
  echo "ERROR: acpctl binary not found at $ACPCTL"
  echo "       Build with: go build -o ../../../bin/acpctl ./cmd/acpctl"
  echo "       Or set ACPCTL=/path/to/acpctl"
  exit 1
fi

if [ -z "${TF_VAR_project_id:-}" ]; then
  echo "ERROR: set TF_VAR_project_id=<your-gcp-project-id> before running."
  exit 1
fi
# gcloud works in the project that Terraform makes the VM in, whatever its own
# default is.
export CLOUDSDK_CORE_PROJECT="$TF_VAR_project_id"

# Terraform's google provider signs in by itself: with Application Default
# Credentials where there are any, else with an access token of the gcloud
# account (GOOGLE_OAUTH_ACCESS_TOKEN). A token lives an hour, so each Terraform
# command gets a new one. The version of the provider is that of
# .terraform.lock.hcl.
ADC_FILE="${GOOGLE_APPLICATION_CREDENTIALS:-${CLOUDSDK_CONFIG:-$HOME/.config/gcloud}/application_default_credentials.json}"
tf() {
  if [ -n "${GOOGLE_OAUTH_ACCESS_TOKEN:-}" ] || [ -f "$ADC_FILE" ]; then
    terraform "$@"
  else
    GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)" terraform "$@"
  fi
}
# by_hand: what destroys the VM by hand. Terraform asks there for the values
# that the run has set for itself alone.
by_hand() {
  local token=""
  [ -f "$ADC_FILE" ] || token='GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)" '
  echo "cd '$KIT_DIR/terraform' && ${token}TF_VAR_project_id=$TF_VAR_project_id${ZONE:+ TF_VAR_zone=$ZONE} terraform destroy"
}

echo "=== 1. provision VM ==="
cd "$KIT_DIR/terraform"
tf init -input=false

# A zone may have no free machine of the type. It then answers "does not have
# enough resources", and the next zone is tried. The zone that worked stays
# exported, so every later Terraform command sees the same configuration.
ZONES="${ZONES:-${TF_VAR_zone:-us-central1-a us-central1-b us-central1-c us-central1-f europe-west4-a europe-west4-b europe-west4-c}}"
APPLY_LOG="$(mktemp)"
PROVISIONED=""
VM_NAME=""
ZONE=""
DOWNLOADED=0
# shellcheck source=../../drop.sh
. "$KIT_DIR/../drop.sh"
# The VM goes however the run ends. After a failure the record is not
# downloaded yet: what there is of it comes first.
cleanup() {
  rc=$?
  cleaning "$KIT_DIR"
  rm -f "$APPLY_LOG"
  cd "$KIT_DIR/terraform"
  if [ "$DOWNLOADED" = 0 ] && [ -n "$ZONE" ]; then
    echo
    echo "=== the run failed (exit $rc): download what the VM holds ==="
    gcloud compute ssh "$VM_NAME" --zone="$ZONE" --quiet \
      --command='cd ~/vg && tar czf ~/partial-evidence.tar.gz $(ls -d evidence attestation-validation 2>/dev/null)' \
      && gcloud compute scp "$VM_NAME":~/partial-evidence.tar.gz "./${VM_NAME}-partial-evidence.tar.gz" --zone="$ZONE" --quiet \
      && echo "partial evidence: $(pwd)/${VM_NAME}-partial-evidence.tar.gz"
  fi
  if [ "$rc" -ne 0 ] && [ "$DOWNLOADED" = 0 ] && [ -n "$ZONE" ] && [ -n "${VG_KEEP_ON_FAILURE:-}" ]; then
    echo "cleanup: VG_KEEP_ON_FAILURE is set and the run failed: ${VM_NAME} in ${ZONE} is left for a look. Destroy it yourself: $(by_hand)"
    exit "$rc"
  fi
  echo
  echo "=== 10. teardown VM ==="
  if ! tf destroy -auto-approve; then
    echo "TEARDOWN FAILED: the VM may still run. Destroy it yourself: $(by_hand)" >&2
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
for zone in $ZONES; do
  echo "--- zone $zone ---"
  export TF_VAR_zone="$zone" TF_VAR_region="${zone%-*}"
  if tf apply -auto-approve 2>&1 | tee "$APPLY_LOG"; then
    PROVISIONED="$zone"
    break
  fi
  if grep -q "does not have enough resources\|ZONE_RESOURCE_POOL_EXHAUSTED" "$APPLY_LOG"; then
    echo "(zone $zone has no capacity for the machine type; trying the next)"
    continue
  fi
  exit 1
done
if [ -z "$PROVISIONED" ]; then
  echo "ERROR: no zone in '$ZONES' had capacity for the machine type"
  exit 1
fi

VM_NAME="$(tf output -raw instance_name)"
ZONE="$(tf output -raw zone)"

echo "=== 1a. wait for SSH ==="
for _ in $(seq 1 30); do
  if gcloud compute ssh "$VM_NAME" --zone="$ZONE" --command="echo ready" \
        --quiet >/dev/null 2>&1; then
    break
  fi
  sleep 5
done

echo
echo "=== 2. upload scripts + acpctl to VM ==="
gcloud compute scp --recurse "$KIT_DIR/scripts" "$VM_NAME":~/scripts \
  --zone="$ZONE" --quiet
gcloud compute scp "$ACPCTL" "$VM_NAME":~/acpctl --zone="$ZONE" --quiet

echo
echo "=== 3-8. run all phases on the VM ==="
gcloud compute ssh "$VM_NAME" --zone="$ZONE" --quiet --command='
  set -e
  # A non-interactive ssh shell does not read ~/.bashrc, so the tools the
  # bootstrap installs are put on PATH here for every later step.
  export PATH="$PATH:/usr/local/go/bin:$HOME/.cargo/bin"
  chmod +x ~/scripts/*.sh
  cd ~ && mkdir -p vg && cd vg && cp ~/acpctl ./acpctl && chmod +x ./acpctl

  ~/scripts/01-bootstrap-vm.sh
  ~/scripts/02-capture-attestation.sh
  # Before 02b, whose manifest names what this one sealed.
  ~/scripts/03-demo1-single-bundle.sh
  # 02b ends with 2 when AMD'\''s key service cannot be reached: the report is
  # there, and 02c verifies it later. Any other failure ends the run.
  rc=0; ~/scripts/02b-cryptographic-attestation.sh || rc=$?
  if [ "$rc" -eq 2 ]; then
    echo "(chain validation deferred: AMD KDS unreachable; run 02c later)"
  elif [ "$rc" -ne 0 ]; then
    echo "02b-cryptographic-attestation.sh failed (exit $rc)"; exit "$rc"
  fi
  ~/scripts/04-demo2-chain.sh
  ~/scripts/05-inference-test.sh
  ~/scripts/06-pack-evidence.sh
'

echo
echo "=== 9. download evidence to laptop ==="
gcloud compute scp "$VM_NAME":~/"${VM_NAME}"-evidence.tar.gz ./ \
  --zone="$ZONE" --quiet
DOWNLOADED=1

echo
echo "evidence: $(pwd)/${VM_NAME}-evidence.tar.gz"
ls -lh "${VM_NAME}-evidence.tar.gz"

echo
# 02b writes this file only when the chain was verified.
if ! tar tzf "${VM_NAME}-evidence.tar.gz" | grep '/11-policy-validation-summary\.txt$' >/dev/null; then
  echo "=== the report is NOT VERIFIED yet: AMD's key service could not be reached; run 02c-deferred-vcek-fetch.sh on the record ==="
  exit 2
fi
echo "=== ✓ all phases done; the VM is destroyed now ==="
