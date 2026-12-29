#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# full-test-run.sh: run the AWS Nitro kit on one EC2 instance, from your
# computer.
#
# It makes an m5.xlarge with Terraform (../terraform), copies the tree to it
# and runs the scripts of ../scripts there: the attestation document of an
# enclave in production mode, then a model sealed, opened and asked. It
# downloads the record and destroys the instance. A step that fails ends the
# run, and its exit code is the run's: what the instance holds by then is
# downloaded, and the instance is destroyed all the same.
#
# Needs terraform, rsync, ssh, scp and curl, AWS credentials that Terraform can
# read, and these variables:
#   TF_VAR_ssh_key_name=<name>        an EC2 key pair of the region; required
#   SSH_KEY=<file>                    its private key; default ~/.ssh/<name>.pem
#   SSH_FROM=<address>/32             who may reach port 22; default this
#                                     computer, as checkip.amazonaws.com sees it
#   TF_VAR_create_iam_role=false      no role for the instance: the run needs none
#   TF_VAR_region, TF_VAR_availability_zone, TF_VAR_instance_name
#   EVIDENCE_OUT=<folder>             for the record; default the current folder
#
# ../scripts/08-normalize-attestation-output.py then checks the document, and
# ../scripts/07-cross-vm-matrix.sh puts several records side by side.

set -euo pipefail

KIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$(cd "$KIT_DIR/../../.." && pwd)"

if [ -z "${TF_VAR_ssh_key_name:-}" ]; then
  echo "ERROR: set TF_VAR_ssh_key_name=<your EC2 key pair name> before running."
  exit 1
fi
SSH_KEY="${SSH_KEY:-$HOME/.ssh/${TF_VAR_ssh_key_name}.pem}"
if [ ! -f "$SSH_KEY" ]; then
  echo "ERROR: SSH private key not found at $SSH_KEY (set SSH_KEY=<path>)."
  exit 1
fi
# Port 22 opens to one address. Without one the run does not begin.
# shellcheck source-path=SCRIPTDIR source=../../../../deploy/lib/ssh-from.sh
. "$KIT_DIR/../../../deploy/lib/ssh-from.sh"
SSH_FROM="${SSH_FROM:-${TF_VAR_allowed_ssh_cidr:-$(vg_ssh_from https://checkip.amazonaws.com "set SSH_FROM=<address>/32")}}"
export TF_VAR_allowed_ssh_cidr="$SSH_FROM"
EVIDENCE_OUT="${EVIDENCE_OUT:-$(pwd)}"
mkdir -p "$EVIDENCE_OUT"
EVIDENCE_OUT="$(cd "$EVIDENCE_OUT" && pwd)"

SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=30)
REMOTE_KIT='$HOME/core/scripts/hardware-test/aws-nitro/scripts'   # expanded on the instance

PUBLIC_IP=""
INSTANCE_ID=""
AZ=""
STATE="started"

# shellcheck source=../../drop.sh
. "$KIT_DIR/../drop.sh"
cleanup() {
  rc=$?
  cleaning "$KIT_DIR"
  if [ "$STATE" != "packed" ] && [ -n "$PUBLIC_IP" ]; then
    echo
    echo "=== run ended in state '$STATE': best-effort download of whatever the instance holds ==="
    ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" \
      'cd ~/vg/attestation-validation 2>/dev/null && tar czf ~/partial-evidence.tar.gz . && echo packed' \
      && scp "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}:~/partial-evidence.tar.gz" \
             "$EVIDENCE_OUT/${INSTANCE_ID:-unknown}-partial-evidence.tar.gz"
  fi
  echo
  echo "=== 12. teardown EC2 instance ==="
  cd "$KIT_DIR/terraform"
  if terraform destroy -input=false -auto-approve; then
    echo "teardown done (run state: $STATE, exit $rc)"
  else
    # Terraform asks there for the values that the run has set for itself alone.
    echo "TEARDOWN FAILED: the instance may still run. Destroy it yourself: cd '$KIT_DIR/terraform' && ${TF_VAR_region:+TF_VAR_region=$TF_VAR_region }TF_VAR_ssh_key_name=$TF_VAR_ssh_key_name TF_VAR_allowed_ssh_cidr=127.0.0.1/32 terraform destroy" >&2
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}

echo "=== 1. provision EC2 instance with Nitro Enclaves enabled ==="
cd "$KIT_DIR/terraform"
terraform init -input=false
trap cleanup EXIT   # before the apply: one that fails can leave an instance
terraform apply -input=false -auto-approve

INSTANCE_ID="$(terraform output -raw instance_id)"
INSTANCE_NAME="$(terraform output -raw instance_name)"
PUBLIC_IP="$(terraform output -raw public_ip)"
AZ="$(terraform output -raw availability_zone)"
AMI_ID="$(terraform output -raw ami_id_used)"
echo "Instance: $INSTANCE_ID ($INSTANCE_NAME) at $PUBLIC_IP in $AZ, AMI $AMI_ID"
terraform output -json > "$EVIDENCE_OUT/terraform-outputs.json"
STATE="provisioned"

echo
echo "=== 1a. wait for SSH ==="
for _ in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" "echo ready" >/dev/null 2>&1; then
    break
  fi
  sleep 5
done
ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" "echo ready"

echo
echo "=== 2. upload the tree to ~/core (the kit's scripts run from it) ==="
rsync -az -e "ssh ${SSH_OPTS[*]}" \
  --exclude='.git' --exclude='dist' --exclude='.terraform' \
  --exclude='node_modules' --exclude='.venv' \
  "$CORE_DIR/" "ec2-user@${PUBLIC_IP}:~/core/"
STATE="uploaded"

echo
echo "=== 3. bootstrap (nitro-cli, Docker, Go, allocator, cbor2) ==="
# shellcheck disable=SC2029 # $REMOTE_KIT holds a literal $HOME for the instance's shell
ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" \
  "chmod +x $REMOTE_KIT/*.sh && $REMOTE_KIT/01-bootstrap-vm.sh"
STATE="bootstrapped"

echo
echo "=== 4-11. phases on the instance, with the ne and docker groups active ==="
ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" 'cat > ~/run-phases.sh' <<'PHASES'
#!/usr/bin/env bash
set -euo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/.local/bin"
K="$HOME/core/scripts/hardware-test/aws-nitro/scripts"
cd "$HOME/core"
"$K/02-build-enclave-image.sh"
"$K/02d-build-enclave-image-prod.sh"
"$K/02e-capture-attestation-prod.sh"
"$K/02c-fetch-nitro-root-ca.sh"
"$K/03-demo1-single-bundle.sh"
"$K/04-demo2-chain.sh"
"$K/05-inference-test.sh"
"$K/06-pack-evidence.sh"
PHASES
ssh "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}" \
  'chmod +x ~/run-phases.sh && exec sg ne -c "exec sg docker -c ~/run-phases.sh"'
STATE="phases-done"

echo
echo "=== 11a. download evidence to the laptop ==="
EVIDENCE_FILE="${INSTANCE_ID}-${AZ}-aws-nitro-evidence.tar.gz"
scp "${SSH_OPTS[@]}" "ec2-user@${PUBLIC_IP}:~/${EVIDENCE_FILE}" "$EVIDENCE_OUT/"
ls -lh "$EVIDENCE_OUT/${EVIDENCE_FILE}"
STATE="packed"

echo
echo "evidence: $EVIDENCE_OUT/${EVIDENCE_FILE}"
echo "next, on the laptop:"
echo "  mkdir -p <evidence-root>/01-VM1-${AZ}"
echo "  tar xzf $EVIDENCE_OUT/${EVIDENCE_FILE} --strip-components=1 -C <evidence-root>/01-VM1-${AZ}"
echo "  $KIT_DIR/scripts/08-normalize-attestation-output.py <evidence-root>/01-VM1-${AZ}"
echo "  $KIT_DIR/scripts/07-cross-vm-matrix.sh <evidence-root>"
echo
echo "=== ✓ all phases done; the trap tears the instance down ==="
