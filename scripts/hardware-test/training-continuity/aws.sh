#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The recipe of run.sh on one EC2 instance with AMD SEV-SNP: stopped at steps
# 80 and 160 and continued to 240, it must be the recipe run in one go
# (ADR 0040, decision 4). There is no sentinel, authority or failover here.
#
# The run:
#   1. launches one m6a.2xlarge (AMD Milan, 8 vCPUs) with AmdSevSnp enabled
#      from Canonical's current Ubuntu 24.04 image, with a key pair and a
#      security group of its own (ssh from this machine's address only);
#   2. copies the worker package, common.sh, recipe.sh and aws-guest.sh over
#      ssh and runs aws-guest.sh as root;
#   3. brings the results back to evidence/aws/<stamp>/ and checks them. The
#      run ends with 0 when it prints RESULT: PASS;
#   4. given the stamp of a run.sh record, lays this machine's digests beside
#      those of Compute Engine, at steps 160 and 240. Equal ones mean that a
#      genome moved between the two is continued exactly. This comparison is
#      written down and does not decide the result;
#   5. deletes the instance, the key pair and the security group, also after a
#      failure. The run ends with 4 when a machine may still run.
#
# Needs aws, signed in to an account that may run EC2 in the region, git,
# ssh, curl and python3: one m6a.2xlarge for about half an hour.
#
# Usage: aws.sh [region] [instance-type] [run.sh evidence stamp]
#        (us-east-2 and m6a.2xlarge unless given; SEV-SNP is on m6a, c6a and
#        r6a, in us-east-2 and eu-west-1)
set -euo pipefail

REGION="${1:-us-east-2}"
TYPE="${2:-m6a.2xlarge}"
BESIDE="${3:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
FAILOVER="$ROOT/scripts/hardware-test/gcp-failover"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="vg-tc-aws-$(echo "$STAMP" | tr 'A-Z' 'a-z')"
EVIDENCE="$HERE/evidence/aws/$STAMP"; mkdir -p "$HERE/evidence/aws"; mkdir "$EVIDENCE"   # of two runs begun in one second, the second ends here
BUILD="$(mktemp -d)"
RUNLOG="$EVIDENCE/runner.log"
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
[ -z "$BESIDE" ] || [ -d "$HERE/evidence/$BESIDE" ] || { echo "no run.sh record $HERE/evidence/$BESIDE"; exit 2; }

ASKED=""; ID=""; SG=""; KEY="$NAME"
# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  [ -z "$ASKED" ] || [ -n "$ID" ] || ID="$(ec2_named "$REGION" "$NAME")" || LEFT=1
  log "cleanup: terminating $NAME ($ID), removing the key pair and the security group"
  if [ -n "$ID" ]; then
    aws ec2 terminate-instances --region "$REGION" --instance-ids "$ID" >/dev/null 2>&1
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids "$ID" >/dev/null 2>&1
    left="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$ID" --query 'Reservations[].Instances[].State.Name' --output text 2>/dev/null)" || left="not known"
    echo "instance $ID state after cleanup: ${left:-gone} at $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee "$EVIDENCE/vm-deleted.txt"
    case "$left" in ''|terminated) ;; *) echo "WARNING: $ID in $REGION may still run; terminate it by hand"; LEFT=1;; esac
  fi
  drop "the key pair $KEY" aws ec2 delete-key-pair --region "$REGION" --key-name "$KEY"
  [ -z "$SG" ] || DROP_TRIES=12 drop "the security group $SG" aws ec2 delete-security-group --region "$REGION" --group-id "$SG"
  rm -rf "$BUILD"
  # The record is closed last: nothing is written to it after its digests.
  ( cd "$EVIDENCE" && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
  echo "record closed: ${EVIDENCE#"$ROOT"/} ($(wc -l < "$EVIDENCE/sha256sums.txt" | tr -d ' ') files, sha256sums.txt)"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT

log "== 0. the worker package from $(git -C "$ROOT" rev-parse --short=12 HEAD)"
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
cp "$FAILOVER/common.sh" "$HERE/recipe.sh" "$HERE/aws-guest.sh" "$BUILD/"
( cd "$BUILD" && shasum -a 256 worker.tgz common.sh recipe.sh aws-guest.sh ) | tee "$EVIDENCE/inputs.sha256"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
git -C "$ROOT" status --porcelain -- workers/genome scripts/hardware-test/training-continuity scripts/hardware-test/gcp-failover/common.sh \
  ':(exclude)scripts/hardware-test/training-continuity/evidence' > "$EVIDENCE/code-dirty.txt"
[ -s "$EVIDENCE/code-dirty.txt" ] && log "   note: the tree differs from $(cut -c1-12 "$EVIDENCE/code-rev.txt") in $(wc -l < "$EVIDENCE/code-dirty.txt" | tr -d ' ') paths (code-dirty.txt)"

log "== 1. the instance: $TYPE with AmdSevSnp enabled in $REGION"
AMI="$(aws ssm get-parameter --region "$REGION" --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)"
aws ec2 create-key-pair --region "$REGION" --key-name "$KEY" --key-type ed25519 --key-format pem --query KeyMaterial --output text > "$BUILD/key.pem"
chmod 600 "$BUILD/key.pem"
VPC="$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
MYIP="$(curl -sS https://checkip.amazonaws.com | tr -d '[:space:]')"
SG="$(aws ec2 create-security-group --region "$REGION" --group-name "$NAME" --description "ssh for the training-continuity kit, one address, one run" --vpc-id "$VPC" --query GroupId --output text)"
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG" --protocol tcp --port 22 --cidr "$MYIP/32" >/dev/null
ASKED=1 # before the call: one that is cut off can leave the instance
ID="$(aws ec2 run-instances --region "$REGION" --image-id "$AMI" --instance-type "$TYPE" --cpu-options AmdSevSnp=enabled \
  --key-name "$KEY" --security-group-ids "$SG" --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":40,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME},{Key=app,Value=vaultgenome},{Key=purpose,Value=training-continuity-kit}]" \
  --query 'Instances[0].InstanceId' --output text)"
aws ec2 wait instance-running --region "$REGION" --instance-ids "$ID"
aws ec2 describe-instances --region "$REGION" --instance-ids "$ID" \
  --query 'Reservations[0].Instances[0].{type:InstanceType,zone:Placement.AvailabilityZone,ami:ImageId,sevsnp:CpuOptions.AmdSevSnp,boot:CurrentInstanceBootMode}' --output json | tee "$EVIDENCE/instance.json"
IP="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SSH=(ssh -i "$BUILD/key.pem" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$BUILD/known_hosts" -o ConnectTimeout=10 -o BatchMode=yes -o ServerAliveInterval=30)
SCP=(scp -q -i "$BUILD/key.pem" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$BUILD/known_hosts" -o BatchMode=yes)
n=0; until "${SSH[@]}" -n "ubuntu@$IP" true 2>/dev/null || [ $n -ge 36 ]; do sleep 5; n=$((n+1)); done
# The instance's address is not written down: the record names no address.
"${SSH[@]}" -n "ubuntu@$IP" true || { log "no ssh to the instance after $((n*5)) s"; exit 1; }
log "   $ID is up, ssh after $((n*5)) s"

log "== 2. the worker package and the scripts over ssh; aws-guest.sh runs as root"
"${SSH[@]}" -n "ubuntu@$IP" 'mkdir -p /home/ubuntu/e2e'
"${SCP[@]}" "$BUILD/worker.tgz" "$BUILD/common.sh" "$BUILD/recipe.sh" "$BUILD/aws-guest.sh" "ubuntu@$IP:/home/ubuntu/e2e/"
# The guest's transcript is kept; its exit status is read, not left to -e.
set +e
"${SSH[@]}" -n "ubuntu@$IP" 'sudo bash /home/ubuntu/e2e/aws-guest.sh' > "$EVIDENCE/guest.out" 2>&1
GUEST_RC=$?
set -e
log "   aws-guest.sh exit $GUEST_RC"

log "== 3. the results back"
"${SCP[@]}" "ubuntu@$IP:/home/ubuntu/e2e/results.tgz" "$EVIDENCE/results.tgz"
tar xzf "$EVIDENCE/results.tgz" -C "$EVIDENCE"
RES="$(find "$EVIDENCE" -mindepth 1 -maxdepth 1 -type d -name '2*Z' | head -1)"
[ -n "$RES" ] || { log "no results directory in results.tgz"; exit 1; }
mv "$RES" "$EVIDENCE/guest"; RES="$EVIDENCE/guest"
rm -f "$EVIDENCE/results.tgz"

log "== 4. what was proven on this machine"
grep -E '^(cpu=|sev-snp guest:|replay:|compare:|CONTINUED EXACT)' "$RES/steps.txt" | sed 's/^/   /' | tee -a "$RUNLOG" || true
fail=0
ok()  { log "   ok    $1"; }
bad() { log "   FAIL  $1"; fail=1; }
python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("sevsnp")=="enabled" else 1)' "$EVIDENCE/instance.json" && ok "EC2 says the instance runs with AmdSevSnp enabled" || bad "EC2 does not say AmdSevSnp is enabled"
if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d["training"]; sys.exit(0 if t["step"]==240 and [c["step"] for c in t["continued_from"]]==[80,160] and d["losses"]==240 else 1)' "$RES/continued-training.json" 2>/dev/null; then
  ok "the genome stands at step 240, continued from steps 80 and 160, with 240 losses"; else bad "the continued genome is not step 240 continued from 80 and 160"; fi
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r.get("exact") is True and r.get("losses_equal") is True and r.get("max_abs_diff")==0 else 1)' "$RES/replay.json" 2>/dev/null \
  && ok "replay holds the continued genome to the whole recipe: exact" || bad "replay of the continued genome is not exact"
if [ "$(grep -c '^same ' "$RES/compare.txt" 2>/dev/null)" = 7 ] && ! grep -q '^DIFFERENT' "$RES/compare.txt" && grep -q '^losses equal 240 240$' "$RES/compare.txt"; then
  ok "the continued genome is, in all 7 files and all 240 losses, the recipe run here in one go"; else bad "the continued genome differs from the recipe run in one go"; fi

if [ -n "$BESIDE" ]; then
  G="$HERE/evidence/$BESIDE"
  log "== 5. beside the Compute Engine record $BESIDE (a measurement; it does not decide the result)"
  {
    echo "this machine:    $(grep -m1 '^cpu=' "$RES/steps.txt")"
    echo "compute engine:  primary $(grep -m1 'Model name' "$G/primary/system.txt" | sed 's/.*: *//'), standby $(grep -m1 'Model name' "$G/standby/system.txt" | sed 's/.*: *//')"
    for pair in "generation-1.sha256:primary/generation-1.sha256:generation 1 (step 160) against the primary's" "continued.sha256:standby/continued.sha256:the continued genome (step 240) against the standby's"; do
      mine="${pair%%:*}"; rest="${pair#*:}"; theirs="${rest%%:*}"; what="${rest#*:}"
      echo "$what:"
      join -j 2 <(sort -k2 "$RES/$mine") <(sort -k2 "$G/$theirs") | awk '{ printf "  %-10s %s\n", ($2==$3 ? "same" : "DIFFERENT"), $1 }'
    done
  } | tee "$EVIDENCE/beside-compute-engine.txt" | sed 's/^/   /' | tee -a "$RUNLOG"
  if grep -q DIFFERENT "$EVIDENCE/beside-compute-engine.txt"; then
    log "   measured: this machine and Compute Engine's do not take the recipe to the same bits"
  else
    log "   measured: this machine and Compute Engine's take the recipe to the same bits, at step 160 and at step 240"
  fi
fi

log "== evidence: ${EVIDENCE#"$ROOT"/}"
[ "$GUEST_RC" = 0 ] || { log "aws-guest.sh exited $GUEST_RC"; fail=1; }
[ "$fail" = 0 ] && log "RESULT: PASS" || { log "RESULT: FAIL"; exit 1; }
