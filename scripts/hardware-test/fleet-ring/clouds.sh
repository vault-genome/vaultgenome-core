#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit on machines of the clouds: where each machine stands,
# how it is made and unmade, and the run's channel to it. Sourced by run.sh
# after lib.sh: the channel's verbs here take the place of the dry run's.
#
# Every machine is reached the same way, whatever cloud it stands in: over
# ssh, as the user vg, with the run's own key, its host key given it by the
# run (cloud-config) so that nothing is trusted on first sight; port 22
# open to the runner's address alone. The run reads each machine through a
# mirror of its public records on the runner's machine — heartbeats, seal
# records, the arming, a custodian's report, the daemons' logs, the list of
# the bundles it holds whole —, refreshed every two seconds: what lib.sh
# and modes.sh read there, they read as on a workstation. No bundle, share
# or key is mirrored: the ring copies its chains by itself (stage 4, §3.5).
#
# The caller sets W, KIT, BUILD, EVIDENCE, LAYOUT (one-cloud or
# three-clouds), LOW (the run's name, lower case), PROJECT (Compute Engine's)
# and MYIP (the runner's address).
#
# shellcheck shell=bash
# shellcheck disable=SC2034  # the paths of a machine below are read by run.sh too

TAG="vg-fr-$LOW"
AWS_REGION="${VG_AWS_REGION:-us-east-2}"
AZ_LOCATION="${VG_AZURE_LOCATION:-westeurope}"
# The zone of Azure's hosts whose firmware stands above AMD's floor, as
# authority-quorum's record of 2026-11-28 found westeurope's zone 1.
AZ_ZONE="${VG_AZURE_ZONE:-1}"
AZ_IMAGE="Canonical:ubuntu-24_04-lts:cvm:latest"
AZ_RG="$TAG"
HOME_ON=/opt/fr/home   # every machine's home of the kit
KIT_ON=/opt/fr/kit     # the kit, as the runner gave it
BIN_ON=/opt/fr/bin     # the programs, as the runner built them

# A server of the fleet on Compute Engine is an n2d-standard-8, the
# training kits' machine for the recipe's eight threads; in the rehearsal,
# where all five servers and three custodians stand on Compute Engine, an
# n2d-standard-4: 26 vCPUs in all, as a project with a quota of 32 vCPUs
# across regions and 16 N2D vCPUs in a region has room for. Training is
# slower there, and the ring the same.
GCP_SERVER=n2d-standard-8
[ "$LAYOUT" != one-cloud ] || GCP_SERVER=n2d-standard-4

# where <machine>: where the machine stands in the run's layout — its cloud,
# its zones (Compute Engine) or region, its type, its chip's family.
where() {
  local gz
  case "$LAYOUT:$1" in
    *:server-1) echo "gcp europe-west4-a,europe-west4-b,europe-west4-c $GCP_SERVER gcp-sev-snp" ;;
    three-clouds:server-2) echo "aws $AWS_REGION m6a.2xlarge aws-sev-snp" ;;
    one-cloud:server-2) echo "gcp us-east4-a,us-east4-b,us-east4-c $GCP_SERVER gcp-sev-snp" ;;
    three-clouds:server-3) echo "azure $AZ_LOCATION Standard_DC8as_v5 azure-sev-snp" ;;
    one-cloud:server-3) echo "gcp europe-west1-b,europe-west1-c,europe-west1-d $GCP_SERVER gcp-sev-snp" ;;
    *:server-4) echo "gcp us-central1-a,us-central1-b,us-central1-c,us-central1-f $GCP_SERVER gcp-sev-snp" ;;
    *:server-5) echo "gcp europe-west3-a,europe-west3-b,europe-west3-c $GCP_SERVER gcp-sev-snp" ;;
    *:custodian-1) echo "gcp europe-west4-a,europe-west4-b,europe-west4-c n2d-standard-2 gcp-sev-snp-vtpm" ;;
    three-clouds:custodian-2) echo "aws $AWS_REGION m6a.large aws-sev-snp" ;;
    one-cloud:custodian-2) echo "gcp us-east4-a,us-east4-b,us-east4-c n2d-standard-2 gcp-sev-snp-vtpm" ;;
    three-clouds:custodian-3) echo "azure $AZ_LOCATION Standard_DC4as_v5 azure-sev-snp" ;;
    one-cloud:custodian-3) echo "gcp europe-west1-b,europe-west1-c,europe-west1-d n2d-standard-2 gcp-sev-snp-vtpm" ;;
    *:reserve-1) gz="europe-west3-a,europe-west3-b,europe-west3-c"; echo "gcp $gz n2d-standard-2 gcp-sev-snp-vtpm" ;;
    *) echo "clouds.sh: no place for $1 in $LAYOUT" >&2; return 1 ;;
  esac
}
# place_of <machine>: its place as the policy names it — its cloud and
# region. This run's, in place of lib.sh's.
place_of() {
  local cloud zones _
  read -r cloud zones _ <<< "$(where "$1")" || return 1
  if [ "$cloud" = gcp ]; then zones="${zones%%,*}"; zones="${zones%-*}"; fi
  echo "$cloud-$zones"
}
family_of() { local _a _b _c f; read -r _a _b _c f <<< "$(where "$1")"; echo "$f"; }

# --- the run's keys --------------------------------------------------------------------------------------------------

# keys <machine>...: the run's key, and the cloud-config each machine is
# made with: the user vg, the run's key the one that may come in. A machine
# of EC2 or Azure is given its host key too, which the run knows it by; on
# Compute Engine the guest agent makes the machine's host keys at its first
# boot and publishes them in the machine's guest attributes, which the run
# reads through Compute Engine's API (known), as gcloud's own ssh does.
keys() {
  local m
  mkdir -p "$W/keys"
  [ -f "$W/keys/kit" ] || ssh-keygen -q -t ed25519 -N '' -C "$TAG" -f "$W/keys/kit"
  : > "$W/keys/known_hosts"
  for m in "$@"; do
    { echo '#cloud-config'
      if [ "$(where "$m" | cut -d' ' -f1)" != gcp ]; then
        ssh-keygen -q -t ed25519 -N '' -C "$TAG-$m" -f "$W/keys/host-$m"
        echo 'ssh_deletekeys: true'
        echo 'ssh_keys:'
        echo '  ed25519_private: |'
        sed 's/^/    /' "$W/keys/host-$m"
        echo "  ed25519_public: $(cat "$W/keys/host-$m.pub")"
      fi
      echo 'users:'
      echo '  - default'
      echo '  - name: vg'
      echo '    sudo: ALL=(ALL) NOPASSWD:ALL'
      echo '    shell: /bin/bash'
      echo '    ssh_authorized_keys:'
      echo "      - $(cat "$W/keys/kit.pub")"
    } > "$W/keys/user-data-$m"
  done
}

# --- the machines ----------------------------------------------------------------------------------------------------

# up <machine>: the machine made where it stands, its address in
# $W/ip.<machine>. A Compute Engine machine is tried zone by zone, in
# rounds, as authority-quorum's boot does: a zone out of capacity again in
# the next round, one that does not offer the configuration, or refuses
# otherwise, not again.
up() {
  local m="$1" cloud zones type family
  read -r cloud zones type family <<< "$(where "$m")"
  case "$cloud" in
    gcp) gcp_up "$m" "$zones" "$type" "$family" ;;
    aws) aws_up "$m" "$type" ;;
    azure) azure_up "$m" "$type" ;;
  esac
}
gcp_up() {
  local m="$1" type="$3" family="$4" z round again said vtpm=() name="$TAG-$1"
  [ "$family" != gcp-sev-snp-vtpm ] || vtpm=(--shielded-vtpm --shielded-integrity-monitoring)
  for round in $(seq 1 10); do
    again=0
    for z in ${2//,/ }; do
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" \
          --machine-type "$type" --min-cpu-platform "AMD Milan" \
          --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
          --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 40GB \
          --tags "$TAG" --no-service-account --no-scopes \
          --metadata "block-project-ssh-keys=TRUE,enable-oslogin=FALSE,enable-guest-attributes=TRUE" --metadata-from-file "user-data=$W/keys/user-data-$m" \
          ${vtpm[@]+"${vtpm[@]}"} > /dev/null 2> "$W/up-$m.err"; then
        echo "$z" > "$W/zone.$m"
        gcloud compute instances describe "$name" --project "$PROJECT" --zone "$z" \
          --format 'value(networkInterfaces[0].accessConfigs[0].natIP)' > "$W/ip.$m"
        log "   $m: $type, $family, in $z, at $(cat "$W/ip.$m") (round $round)"
        return 0
      fi
      said="$(tr -s '\n ' '  ' < "$W/up-$m.err" | cut -c1-300)"
      if grep -q 'configuration_availability\|is not supported in the' "$W/up-$m.err"; then
        log "   $z does not offer this configuration for $m: $said"
      elif grep -q 'ZONE_RESOURCE_POOL_EXHAUSTED\|currently unavailable\|does not have enough resources' "$W/up-$m.err"; then
        again=1; log "   $z has no capacity for $m: $said"
      else
        log "   $z refused $m: $said"
      fi
      gcloud compute instances delete "$name" --project "$PROJECT" --zone "$z" --quiet > /dev/null 2>&1 || true
    done
    [ "$again" = 1 ] || { log "   no zone would make $m"; return 1; }
    log "   round $round: no capacity for $m; waiting 90 s"; sleep 90
  done
  log "   no capacity for $m after 10 rounds"; return 1
}
aws_up() {
  local m="$1" type="$2" ami vpc sg id
  ami="$(aws ssm get-parameter --region "$AWS_REGION" --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)"
  if [ ! -s "$W/aws-sg" ]; then
    vpc="$(aws ec2 describe-vpcs --region "$AWS_REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
    aws ec2 create-security-group --region "$AWS_REGION" --group-name "$TAG" --description "fleet-ring kit, one run" --vpc-id "$vpc" \
      --query GroupId --output text > "$W/aws-sg"
  fi
  sg="$(cat "$W/aws-sg")"
  id="$(aws ec2 run-instances --region "$AWS_REGION" --image-id "$ami" --instance-type "$type" --cpu-options AmdSevSnp=enabled \
    --security-group-ids "$sg" --associate-public-ip-address --user-data "file://$W/keys/user-data-$m" \
    --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":40,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$TAG-$m},{Key=app,Value=vaultgenome},{Key=purpose,Value=fleet-ring-kit}]" \
    --query 'Instances[0].InstanceId' --output text)"
  echo "$id" > "$W/aws-id.$m"
  aws ec2 wait instance-running --region "$AWS_REGION" --instance-ids "$id"
  aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$id" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text > "$W/ip.$m"
  log "   $m: $type with AmdSevSnp enabled in $AWS_REGION ($id), at $(cat "$W/ip.$m")"
}
azure_up() {
  local m="$1" size="$2"
  [ -e "$W/azure-rg" ] || { az group create -n "$AZ_RG" -l "$AZ_LOCATION" --tags app=vaultgenome purpose=fleet-ring-kit -o none && touch "$W/azure-rg"; }
  az vm create -g "$AZ_RG" -n "$TAG-$m" -l "$AZ_LOCATION" --zone "$AZ_ZONE" --image "$AZ_IMAGE" --size "$size" \
    --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
    --enable-secure-boot true --enable-vtpm true \
    --public-ip-sku Standard --admin-username vg --ssh-key-values "@$W/keys/kit.pub" \
    --custom-data "$W/keys/user-data-$m" --nsg-rule NONE \
    --query publicIpAddress -o tsv > "$W/ip.$m"
  log "   $m: $size, a Confidential VM, in $AZ_LOCATION zone $AZ_ZONE, at $(cat "$W/ip.$m")"
}

# open <machine>...: what may reach the machines — port 22 from the runner
# alone; the API of a server (8443) and a custodian's word (8444) from the
# run's machines alone.
open() {
  local m ips=() cidrs nsg
  for m in "$@"; do ips+=("$(cat "$W/ip.$m")/32"); done
  cidrs="$(IFS=,; echo "${ips[*]}")"
  if grep -q '^gcp ' <(for m in "$@"; do where "$m"; done); then
    gcloud compute firewall-rules create "$TAG-ssh" --project "$PROJECT" --allow tcp:22 --source-ranges "$MYIP/32" --target-tags "$TAG" -q > /dev/null
    gcloud compute firewall-rules create "$TAG-ring" --project "$PROJECT" --allow tcp:8443,tcp:8444 --source-ranges "$cidrs" --target-tags "$TAG" -q > /dev/null
  fi
  if [ -s "$W/aws-sg" ]; then
    aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" \
      --ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=$MYIP/32}]" > /dev/null
    for c in "${ips[@]}"; do
      aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" \
        --ip-permissions "IpProtocol=tcp,FromPort=8443,ToPort=8444,IpRanges=[{CidrIp=$c}]" > /dev/null
    done
  fi
  if [ -e "$W/azure-rg" ]; then
    for m in "$@"; do
      [ "$(where "$m" | cut -d' ' -f1)" = azure ] || continue
      nsg="$(az network nsg list -g "$AZ_RG" --query "[?contains(name, '$TAG-$m')].name | [0]" -o tsv)"
      az network nsg rule create -g "$AZ_RG" --nsg-name "$nsg" -n ssh --priority 100 --protocol Tcp --destination-port-ranges 22 \
        --source-address-prefixes "$MYIP/32" --access Allow -o none
      az network nsg rule create -g "$AZ_RG" --nsg-name "$nsg" -n ring --priority 110 --protocol Tcp --destination-port-ranges 8443 8444 \
        --source-address-prefixes "${ips[@]}" --access Allow -o none
    done
  fi
}

# down: every machine of the run, and every rule, removed; what is left after
# three passes is listed, and the run fails on it.
down() {
  local m z left=""
  for _ in 1 2 3; do
    for z in "$W"/zone.*; do
      [ -f "$z" ] || continue
      m="${z##*/zone.}"
      gcloud compute instances delete "$TAG-$m" --project "$PROJECT" --zone "$(cat "$z")" --quiet > /dev/null 2>&1 || true
    done
    gcloud compute firewall-rules delete "$TAG-ssh" "$TAG-ring" --project "$PROJECT" --quiet > /dev/null 2>&1 || true
    for z in "$W"/aws-id.*; do
      [ -f "$z" ] || continue
      aws ec2 terminate-instances --region "$AWS_REGION" --instance-ids "$(cat "$z")" > /dev/null 2>&1 || true
    done
    if [ -s "$W/aws-sg" ]; then
      for z in "$W"/aws-id.*; do [ -f "$z" ] && aws ec2 wait instance-terminated --region "$AWS_REGION" --instance-ids "$(cat "$z")" 2> /dev/null; done
      aws ec2 delete-security-group --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" > /dev/null 2>&1 || true
    fi
    [ ! -e "$W/azure-rg" ] || az group delete -n "$AZ_RG" --yes -o none 2> /dev/null || true
    left="$(remaining)"
    [ -n "$left" ] || break
  done
  echo "${left:-nothing}" > "$EVIDENCE/left-after-the-run.txt"
  [ -z "$left" ]
}
# remaining: what of the run the clouds still list.
remaining() {
  gcloud compute instances list --project "$PROJECT" --filter "name~^$TAG-" --format 'value(name)' 2> /dev/null
  gcloud compute firewall-rules list --project "$PROJECT" --filter "name~^$TAG-" --format 'value(name)' 2> /dev/null
  [ ! -s "$W/aws-sg" ] || aws ec2 describe-instances --region "$AWS_REGION" --filters "Name=tag:Name,Values=$TAG-*" \
    "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text 2> /dev/null
  if [ -e "$W/azure-rg" ] && az group exists -n "$AZ_RG" 2> /dev/null | grep -q true; then echo "azure resource group $AZ_RG"; fi
  return 0
}

# --- the channel -----------------------------------------------------------------------------------------------------

SSH_OPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ControlMaster=auto -o ControlPersist=30m)
# ssh_to <machine> <command>: the command on the machine, as root.
ssh_to() {
  local m="$1"; shift
  ssh -i "$W/keys/kit" -o UserKnownHostsFile="$W/keys/known_hosts" -o ControlPath="$W/keys/cm-$m" "${SSH_OPTS[@]}" "vg@$(cat "$W/ip.$m")" "sudo bash -c $(printf '%q' "$*")"
}
# known <machine>: the machine's host key is the one ssh knows it by — the
# one the run gave it, or on Compute Engine the one its guest agent
# published, as the API gives it.
known() {
  local key="" n=0
  if [ -f "$W/keys/host-$1.pub" ]; then
    key="$(cut -d' ' -f1,2 "$W/keys/host-$1.pub")"
  else
    while [ -z "$key" ] && [ "$n" -lt 60 ]; do
      key="$(gcloud compute instances get-guest-attributes "$TAG-$1" --project "$PROJECT" --zone "$(cat "$W/zone.$1")" \
        --query-path=hostkeys/ssh-ed25519 --format='value(value)' 2> /dev/null || true)"
      # The attribute holds the key's base64 alone, or with its type.
      if [ -n "$key" ]; then key="ssh-ed25519 ${key#ssh-ed25519 }"; else sleep 5; n=$((n + 1)); fi
    done
    [ -n "$key" ] || { log "   $1 published no host key in its guest attributes"; return 1; }
  fi
  echo "$(cat "$W/ip.$1") $key" >> "$W/keys/known_hosts"
}

# The channel's verbs, as lib.sh names them, over ssh.
on() {
  local m="$1" script="$2" q; shift 2
  q="$(printf '%q ' "$@")"
  ssh_to "$m" "cd $HOME_ON && set -a && . ./env && set +a && bash $KIT_ON/$script $q"
}
put() {
  local tmp
  tmp=".$(basename "$3").part.$$"
  ssh_to "$1" "mkdir -p \"\$(dirname $HOME_ON/$3)\" && cat > $HOME_ON/$tmp && mv -f $HOME_ON/$tmp $HOME_ON/$3" < "$2"
}
get() { ssh_to "$1" "test -f $HOME_ON/$2 && cat $HOME_ON/$2" > "$3"; }
start() {
  local m="$1" d="$2" q; shift 2
  q="$(printf '%q ' "$@")"
  ssh_to "$m" "mkdir -p $HOME_ON/live && systemd-run --unit vg-$d -p WorkingDirectory=$HOME_ON \
    -p StandardOutput=append:$HOME_ON/live/$d.out -p StandardError=append:$HOME_ON/live/$d.log $q" > /dev/null
  echo "$m@$d $(date +%s)" >> "$W/units"
}
destroy() {
  # The kernel crashes, as a machine that is lost does: nothing of it says
  # anything more. It is removed when the run ends, on the record.
  ssh_to "$1" "echo 1 > /proc/sys/kernel/sysrq; echo c > /proc/sysrq-trigger" > /dev/null 2>&1 &
  touch "$W/$1/destroyed"; note "$1 destroyed: its kernel crashed (sysrq c)"
}
hold() { ssh_to "$1" "systemctl kill --signal=SIGSTOP 'vg-*.service'"; note "$1 held still"; }
let_go() { ssh_to "$1" "systemctl kill --signal=SIGCONT 'vg-*.service'"; note "$1 let go"; }
stop_machine() { touch "$W/$1/stopped"; ssh_to "$1" "systemctl stop 'vg-*.service'" || true; }
# alive: every daemon of the run runs still, by the mirror's word of the
# machine's units, but those of a machine the run stopped, destroyed, or
# expects to end; a daemon started in the last twenty seconds the mirror
# may not know yet.
alive() {
  local u at m d
  [ -f "$W/units" ] || return 0
  while read -r u at; do
    m="${u%@*}" d="${u#*@}"
    [ ! -e "$W/$m/stopped" ] && [ ! -e "$W/$m/destroyed" ] || continue
    [ $(( $(date +%s) - at )) -gt 20 ] || continue
    if ! grep -q "^vg-$d.service active$" "$W/$m/units.txt" 2> /dev/null; then
      note "FAILED: the $d of $m ended"; log "FAILED: the $d of $m ended; the end of its log:"
      tail -5 "$W/$m/live/$d.log" 2> /dev/null | cut -c1-400
      return 1
    fi
  done < "$W/units"
}

# --- the mirror ------------------------------------------------------------------------------------------------------

# mirror <machine>...: a loop that keeps each machine's public records in
# $W/<machine>, every two seconds, until the run ends; on each machine its
# own loop lists the bundles it holds whole and the state of its units
# (records.sh), under a unit the run's holds and stops leave alone.
mirror() {
  local m
  for m in "$@"; do
    ssh_to "$m" "systemd-run --unit fr-records bash $KIT_ON/records.sh $HOME_ON" > /dev/null
  done
  ( while :; do
      for m in "$@"; do
        [ ! -e "$W/$m/destroyed" ] || continue
        rsync -a --timeout=20 -e "ssh -i $W/keys/kit -o UserKnownHostsFile=$W/keys/known_hosts -o ControlPath=$W/keys/cm-$m ${SSH_OPTS[*]}" \
          --rsync-path="sudo rsync" --include='*/' --include='heartbeat.json' --include='gen-*.seal.json' --include='arming.json' \
          --include='report.json' --include='endpoint.txt' --include='identity.json' --include='chains.index' --include='units.txt' \
          --include='live/*.log' --include='live/*.out' --include='live/*.json' --exclude='*' --prune-empty-dirs \
          "vg@$(cat "$W/ip.$m"):$HOME_ON/" "$W/$m/" 2> /dev/null || true
      done
      sleep 2
    done ) &
  echo $! > "$W/mirror.pid"
}

# Of the bundles a server holds whole, the mirror knows the names, from the
# list the machine keeps (chains.index): the readers that look at bundles
# look there, in place of lib.sh's.
whole_at() { grep -q "^chains/$(sentinel_of "$2")-p1-t$3/gen-.*\.genome$" "$W/server-$1/chains.index" 2> /dev/null; }
newest_sealed() {
  python3 - "$1" <<'PY'
import calendar, json, os, sys, time
d = sys.argv[1]
server, chain = d.split("/chains/")[0], "chains/" + d.split("/chains/")[1]
try:
    names = [l.strip() for l in open(os.path.join(server, "chains.index")) if l.startswith(chain + "/gen-")]
except OSError:
    sys.exit(0)
for name in sorted(names, reverse=True):
    try:
        at = json.load(open(os.path.join(server, name[: -len(".genome")] + ".seal.json")))["sealed_at"]
    except (OSError, ValueError, KeyError):
        continue
    print(calendar.timegm(time.strptime(at[:19], "%Y-%m-%dT%H:%M:%S")))
    break
PY
}
