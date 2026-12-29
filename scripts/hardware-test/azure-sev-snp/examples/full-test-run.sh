#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# full-test-run.sh: run the Azure SEV-SNP kit on one Confidential VM, from your
# computer.
#
# It makes the VM with Terraform (../terraform), copies the scripts of
# ../scripts and acpctl to it, and runs them there: a model is sealed, opened
# and asked, and the VM's attestation report and a vTPM quote over the
# manifest of what was sealed are verified on the VM and by Microsoft Azure
# Attestation. It downloads the record to ../terraform and destroys the VM. A
# step that fails ends the run, and its exit code is the run's: what the VM
# holds by then is downloaded, and the VM is destroyed all the same.
#
# Needs az, signed in, terraform, ssh, scp and curl. These variables are read:
#   ACPCTL=<file>             acpctl for Linux; default bin/acpctl of the tree
#   SSH_KEY=<file>            private key, with <file>.pub; default
#                             ~/.ssh/id_ed25519
#   SSH_FROM=<address>/32     who may reach port 22 of the VM; default this
#                             computer, as api.ipify.org sees it
#   TF_VAR_location=<region>  default eastus2
#   ARM_SUBSCRIPTION_ID=<id>  default the subscription that az is signed in to
#   VG_KEEP_ON_FAILURE=1      leaves the VM of a failed run for a look

set -euo pipefail

KIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ACPCTL="${ACPCTL:-$KIT_DIR/../../../bin/acpctl}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519}"

if [ ! -x "$ACPCTL" ]; then
  echo "ERROR: acpctl binary not found at $ACPCTL"
  echo "       Build with: go build -o ../../../bin/acpctl ./cmd/acpctl"
  echo "       Or set ACPCTL=/path/to/acpctl"
  exit 1
fi

if [ ! -f "${SSH_KEY}" ] || [ ! -f "${SSH_KEY}.pub" ]; then
  echo "ERROR: SSH keypair not found at ${SSH_KEY}{,.pub}"
  echo "       Generate with: ssh-keygen -t ed25519 -f ${SSH_KEY}"
  exit 1
fi

if ! az account show >/dev/null 2>&1; then
  echo "ERROR: 'az' CLI is not logged in. Run 'az login' first."
  exit 1
fi
# Port 22 opens to one address. Without one the run does not begin.
# shellcheck source-path=SCRIPTDIR source=../../../../deploy/lib/ssh-from.sh
. "$KIT_DIR/../../../deploy/lib/ssh-from.sh"
SSH_FROM="${SSH_FROM:-${TF_VAR_allowed_ssh_cidr:-$(vg_ssh_from https://api.ipify.org "set SSH_FROM=<address>/32")}}"
export TF_VAR_allowed_ssh_cidr="$SSH_FROM"

echo "=== 1. provision Azure Confidential VM ==="
cd "$KIT_DIR/terraform"
TF_VAR_admin_ssh_public_key="$(cat "${SSH_KEY}.pub")"
export TF_VAR_admin_ssh_public_key
# The azurerm provider wants the subscription by name.
ARM_SUBSCRIPTION_ID="${ARM_SUBSCRIPTION_ID:-$(az account show --query id -o tsv)}"
export ARM_SUBSCRIPTION_ID
# What destroys the VM by hand. Terraform asks there for the values that the
# run has set for itself alone.
BY_HAND="cd '$KIT_DIR/terraform' && ARM_SUBSCRIPTION_ID=$ARM_SUBSCRIPTION_ID TF_VAR_allowed_ssh_cidr=127.0.0.1/32 TF_VAR_admin_ssh_public_key=\"\$(cat '${SSH_KEY}.pub')\" terraform destroy"
terraform init -input=false

VM_NAME=""
PUBLIC_IP=""
DOWNLOADED=0
# shellcheck source=../../drop.sh
. "$KIT_DIR/../drop.sh"
# The VM goes however the run ends. After a failure the record is not
# downloaded yet: what there is of it comes first.
cleanup() {
  rc=$?
  cleaning "$KIT_DIR"
  cd "$KIT_DIR/terraform"
  if [ "$DOWNLOADED" = 0 ] && [ -n "$PUBLIC_IP" ]; then
    echo
    echo "=== the run failed (exit $rc): download what the VM holds ==="
    ${SSH} 'cd ~/vg && tar czf ~/partial-evidence.tar.gz $(ls -d evidence attestation-validation 2>/dev/null)' \
      && ${SCP} "azureuser@${PUBLIC_IP}:~/partial-evidence.tar.gz" "./${VM_NAME}-partial-evidence.tar.gz" \
      && echo "partial evidence: $(pwd)/${VM_NAME}-partial-evidence.tar.gz"
  fi
  if [ "$rc" -ne 0 ] && [ -n "$PUBLIC_IP" ] && [ -n "${VG_KEEP_ON_FAILURE:-}" ]; then
    echo "cleanup: VG_KEEP_ON_FAILURE is set and the run failed: ${VM_NAME} at ${PUBLIC_IP} is left for a look. Destroy it yourself: $BY_HAND"
    exit "$rc"
  fi
  echo
  echo "=== 11. teardown VM ==="
  if ! terraform destroy -auto-approve; then
    echo "TEARDOWN FAILED: the VM may still run. Destroy it yourself: $BY_HAND" >&2
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
terraform apply -auto-approve

VM_NAME="$(terraform output -raw instance_name)"
LOCATION="$(terraform output -raw location)"
PUBLIC_IP="$(terraform output -raw public_ip)"
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i ${SSH_KEY} azureuser@${PUBLIC_IP}"
SCP="scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i ${SSH_KEY}"
RG="$(terraform output -raw resource_group)"
echo "VM ${VM_NAME} at ${PUBLIC_IP} (${LOCATION}, resource group ${RG})"

echo
echo "=== 1a. wait for SSH (Azure CVMs take ~60-90s to be SSH-ready) ==="
for _ in $(seq 1 30); do
  if ${SSH} "echo ready" >/dev/null 2>&1; then
    break
  fi
  sleep 5
done

echo
echo "=== 2. upload scripts + acpctl to VM ==="
${SCP} -r "$KIT_DIR/scripts" "azureuser@${PUBLIC_IP}:~/scripts"
${SCP} "$ACPCTL" "azureuser@${PUBLIC_IP}:~/acpctl"

echo
echo "=== 3-9. run all phases on the VM ==="
${SSH} '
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
  ~/scripts/02b-cryptographic-attestation.sh
  ~/scripts/02f-capture-maa-jwt.sh
  ~/scripts/04-demo2-chain.sh
  ~/scripts/05-inference-test.sh
  ~/scripts/06-pack-evidence.sh
'

echo
echo "=== 10. download evidence to laptop ==="
${SCP} "azureuser@${PUBLIC_IP}:~/${VM_NAME}-evidence.tar.gz" ./
DOWNLOADED=1

echo
echo "evidence: $(pwd)/${VM_NAME}-evidence.tar.gz"
ls -lh "${VM_NAME}-evidence.tar.gz"

echo
echo "=== ✓ all phases done; the VM is destroyed now ==="
echo "Both AMD chain (snpguest) and MAA chain (Microsoft JWT) captured + verified."
