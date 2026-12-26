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
# run (cloud-config) so that nothing is trusted on first sight — on Compute
# Engine the one its guest agent publishes too, should it make its own —;
# port 22 open to the runner's address alone, and 8445, where a custodian
# answers the operator's console. The run reads each machine
# through a mirror of its public records on the runner's machine —
# heartbeats, seal records, the arming, a custodian's report, the daemons'
# logs, the list of the bundles it holds whole —, refreshed every two
# seconds: what lib.sh and modes.sh read there, they read as on a
# workstation, and what the record takes of a machine the run destroyed.
# No bundle, share or key is mirrored: the ring copies its chains by
# itself (stage 4, §3.5).
#
# The caller sets W, KIT, BUILD, EVIDENCE, LAYOUT (one-cloud or
# three-clouds), LOW (the run's name, lower case), PROJECT (Compute Engine's),
# MAX_RUN (the minutes after which each cloud ends a machine of the run by
# itself) and MYIP (the runner's address).
#
# shellcheck shell=bash
# shellcheck disable=SC2034  # the paths of a machine below are read by run.sh too

TAG="vg-fr-$LOW"
AWS_REGION="${VG_AWS_REGION:-us-east-2}"
AZ_LOCATION="${VG_AZURE_LOCATION:-westeurope}"
# The zones a machine on Azure is asked for in, one after another. The host
# is Azure's to choose, and some of its hosts run chip firmware below AMD's
# floor, which the programs' verifier refuses (ADR 0033): in westeurope
# those of zones 2 and 3 on 2026-11-28, by authority-quorum's record, and one
# of zone 1 on 2026-12-24, by this kit's. The run asks until the verifier
# takes the chip (run.sh, settle), AZ_ROUNDS times at most.
AZ_ZONES="${VG_AZURE_ZONES:-1 2 3}"
AZ_ROUNDS="${VG_AZURE_ROUNDS:-18}"
AZ_IMAGE="Canonical:ubuntu-24_04-lts:cvm:latest"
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

# Compute Engine offers SEV-SNP on N2D in few regions — authority-quorum's
# machines stood in europe-west4, us-central1, europe-west3 and
# asia-southeast1 —, and us-east4 refuses it in every zone, as
# authority-quorum's records of 2026-11-29 found and the rehearsal's first
# run again. Five servers need places of their own, and
# three custodians as well: in the rehearsal, where every machine stands on
# Compute Engine, a machine's place is the zone it stands in, no two servers
# in one zone and no two custodians (gcp_up). In three clouds a place is a
# region. Each list of zones begins with a zone where authority-quorum's
# machines stood.
#
# where <machine>: where the machine stands in the run's layout — its cloud,
# its zones (Compute Engine) or region, its type, its chip's family.
where() {
  local gz
  case "$LAYOUT:$1" in
    *:server-1) echo "gcp europe-west4-a,europe-west4-b,europe-west4-c $GCP_SERVER gcp-sev-snp" ;;
    three-clouds:server-2) echo "aws $AWS_REGION m6a.2xlarge aws-sev-snp" ;;
    one-cloud:server-2) echo "gcp us-central1-a,us-central1-c,us-central1-b,us-central1-f $GCP_SERVER gcp-sev-snp" ;;
    three-clouds:server-3) echo "azure $AZ_LOCATION Standard_DC8as_v5 azure-sev-snp" ;;
    one-cloud:server-3) echo "gcp asia-southeast1-a,asia-southeast1-b,asia-southeast1-c $GCP_SERVER gcp-sev-snp" ;;
    *:server-4) echo "gcp us-central1-c,us-central1-a,us-central1-b,us-central1-f $GCP_SERVER gcp-sev-snp" ;;
    *:server-5) echo "gcp europe-west3-a,europe-west3-b,europe-west3-c $GCP_SERVER gcp-sev-snp" ;;
    *:custodian-1) echo "gcp europe-west4-a,europe-west4-b,europe-west4-c n2d-standard-2 gcp-sev-snp-vtpm" ;;
    three-clouds:custodian-2) echo "aws $AWS_REGION m6a.large aws-sev-snp" ;;
    one-cloud:custodian-2) echo "gcp us-central1-c,us-central1-a,us-central1-b,us-central1-f n2d-standard-2 gcp-sev-snp-vtpm" ;;
    three-clouds:custodian-3) echo "azure $AZ_LOCATION Standard_DC4as_v5 azure-sev-snp" ;;
    one-cloud:custodian-3) echo "gcp europe-west3-a,europe-west3-b,europe-west3-c n2d-standard-2 gcp-sev-snp-vtpm" ;;
    *:reserve-1) gz="europe-west3-a,europe-west3-b,europe-west3-c"; echo "gcp $gz n2d-standard-2 gcp-sev-snp-vtpm" ;;
    # Another chip of the family of a server of the fleet on Compute Engine
    # (stranger): no server of the fleet, named by no policy.
    *:foreign) echo "gcp europe-west4-a,europe-west4-b,europe-west4-c n2d-standard-2 gcp-sev-snp" ;;
    *) echo "clouds.sh: no place for $1 in $LAYOUT" >&2; return 1 ;;
  esac
}
# place_of <machine>: its place as the policy names it — its cloud and
# region, or in the rehearsal the zone it stands in. This run's, in place of
# lib.sh's.
place_of() {
  local cloud zones _
  read -r cloud zones _ <<< "$(where "$1")" || return 1
  if [ "$cloud" = gcp ] && [ "$LAYOUT" = one-cloud ]; then
    zones="$(cat "$W/zone.$1")"
  elif [ "$cloud" = gcp ]; then
    zones="${zones%%,*}"; zones="${zones%-*}"
  fi
  echo "$cloud-$zones"
}
# taken <machine> <zone>: in the rehearsal, another machine of its kind — a
# server; a custodian, or the machine of the reserve, which takes a
# custodian's place — stands in the zone already.
taken() {
  local f
  for f in "$W"/zone.*; do
    [ -f "$f" ] && [ "$f" != "$W/zone.$1" ] && [ "$(kind_of "${f##*/zone.}")" = "$(kind_of "$1")" ] && [ "$(cat "$f")" = "$2" ] && return 0
  done
  return 1
}
kind_of() { case "$1" in server-*) echo server ;; custodian-* | reserve-*) echo holder ;; *) echo "$1" ;; esac; }
family_of() { local _a _b _c f; read -r _a _b _c f <<< "$(where "$1")"; echo "$f"; }
cloud_of() { local c _; read -r c _ <<< "$(where "$1")"; echo "$c"; }

# --- the run's keys --------------------------------------------------------------------------------------------------

# keys <machine>...: the run's key, and the cloud-config each machine is
# made with: its host key, which the run knows it by; the user vg, the run's
# key the one that may come in; on EC2, its power-off after MAX_RUN minutes.
keys() {
  local m
  mkdir -p "$W/keys"
  [ -f "$W/keys/kit" ] || ssh-keygen -q -t ed25519 -N '' -C "$TAG" -f "$W/keys/kit"
  : > "$W/keys/known_hosts"
  for m in "$@"; do
    ssh-keygen -q -t ed25519 -N '' -C "$TAG-$m" -f "$W/keys/host-$m"
    { echo '#cloud-config'
      echo 'ssh_deletekeys: true'
      echo 'ssh_keys:'
      echo '  ed25519_private: |'
      sed 's/^/    /' "$W/keys/host-$m"
      echo "  ed25519_public: $(cat "$W/keys/host-$m.pub")"
      echo 'users:'
      echo '  - default'
      echo '  - name: vg'
      echo '    sudo: ALL=(ALL) NOPASSWD:ALL'
      echo '    shell: /bin/bash'
      echo '    ssh_authorized_keys:'
      echo "      - $(cat "$W/keys/kit.pub")"
      if [ "$(cloud_of "$m")" = aws ]; then
        echo 'runcmd:'
        echo "  - [shutdown, -P, \"+$MAX_RUN\"]"
      fi
    } > "$W/keys/user-data-$m"
  done
}

# --- the machines ----------------------------------------------------------------------------------------------------

# fits <machine>...: the machines the run makes on Compute Engine fit the
# project's quotas as they stand — vCPUs across regions, N2D vCPUs and
# external addresses in each region —, with room left for the public clock's
# machine, which the same project makes twice a day in us-central1 (four
# vCPUs, an N2D or a C3, and an address); the run makes nothing otherwise.
# What EC2 allows is not read: the account's user may not read it.
fits() {
  local m
  python3 - "$PROJECT" "$(for m in "$@"; do where "$m"; done)" <<'PY'
import collections, json, subprocess, sys
project, lines = sys.argv[1], sys.argv[2].splitlines()
need_all, need = 4, collections.defaultdict(collections.Counter)
need["us-central1"].update({"N2D_CPUS": 4, "IN_USE_ADDRESSES": 1})  # the public clock's machine
for line in lines:
    cloud, zones, kind, _ = line.split()
    if cloud != "gcp":
        continue
    region, vcpus = zones.split(",")[0].rsplit("-", 1)[0], int(kind.rsplit("-", 1)[1])
    need_all += vcpus
    need[region].update({"N2D_CPUS": vcpus if kind.startswith("n2d-") else 0, "IN_USE_ADDRESSES": 1})
def quotas(*what):
    out = subprocess.run(["gcloud", "compute", *what, "--project", project, "--format=json"], check=True, capture_output=True, text=True).stdout
    return {q["metric"]: q for q in json.loads(out)["quotas"]}
ok = True
def holds(where, q, metric, n):
    global ok
    room = int(q[metric]["limit"] - q[metric]["usage"])
    print("%s, %s: %d needed, %d of %d free" % (where, metric, n, room, q[metric]["limit"]))
    ok = ok and n <= room
holds("all regions", quotas("project-info", "describe"), "CPUS_ALL_REGIONS", need_all)
for region in sorted(need):
    q = quotas("regions", "describe", region)
    for metric in sorted(need[region]):
        holds(region, q, metric, need[region][metric])
sys.exit(0 if ok else 1)
PY
}

# up <machine> [<round>]: the machine made where it stands, its address in
# $W/ip.<machine>. A Compute Engine machine is tried zone by zone, in
# rounds, as authority-quorum's boot does: a zone out of capacity again in
# the next round, one that does not offer the configuration, or refuses
# otherwise, not again. A machine on Azure is asked for in the zone of the
# round.
#
# Each machine is made to end by its cloud's own hand once it has run for
# MAX_RUN minutes, whatever becomes of the runner: should the runner's own
# machine go down before the run removes its machines, none runs on.
# Compute Engine deletes it (--max-run-duration); on EC2 it powers itself
# off (its cloud-config), and EC2 terminates a machine of the run that
# powers off (its shutdown behaviour); Azure deallocates it (auto-shutdown),
# its disk and address left in its resource group. A run of the ring takes
# some two hours.
up() {
  local m="$1" cloud zones type family
  read -r cloud zones type family <<< "$(where "$m")"
  case "$cloud" in
    gcp) gcp_up "$m" "$zones" "$type" "$family" ;;
    aws) aws_up "$m" "$type" ;;
    azure) azure_up "$m" "$type" "$2" ;;
  esac
}
gcp_up() {
  local m="$1" type="$3" family="$4" z round again said vtpm=() name="$TAG-$1"
  [ "$family" != gcp-sev-snp-vtpm ] || vtpm=(--shielded-vtpm --shielded-integrity-monitoring)
  for round in $(seq 1 10); do
    again=0
    for z in ${2//,/ }; do
      if [ "$LAYOUT" = one-cloud ] && taken "$m" "$z"; then continue; fi
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" \
          --machine-type "$type" --min-cpu-platform "AMD Milan" \
          --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
          --max-run-duration "${MAX_RUN}m" --instance-termination-action DELETE \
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
      # What the zone said, in one line: Google's own sentence when there is
      # one, as authority-quorum's boot reads it.
      said="$(tr -s '\n ' '  ' < "$W/up-$m.err")"
      case "$said" in *"message: A "*) said="A ${said#*message: A }"; said="${said%% For more information*}" ;; esac
      said="$(printf '%s' "$said" | cut -c1-300)"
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
    --instance-initiated-shutdown-behavior terminate \
    --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":40,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$TAG-$m},{Key=app,Value=vaultgenome},{Key=purpose,Value=fleet-ring-kit}]" \
    --query 'Instances[0].InstanceId' --output text)"
  echo "$id" > "$W/aws-id.$m"
  aws ec2 wait instance-running --region "$AWS_REGION" --instance-ids "$id"
  aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$id" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text > "$W/ip.$m"
  log "   $m: $type with AmdSevSnp enabled in $AWS_REGION ($id), at $(cat "$W/ip.$m")"
}
# azure_zone <round>: the zone of the round.
azure_zone() { local z; read -ra z <<< "$AZ_ZONES"; echo "${z[$((($1 - 1) % ${#z[@]}))]}"; }
# azure_up <machine> <type> <round>: each machine asked for has a resource
# group of its own, named before it is made, which takes everything of the
# machine with it when it goes. Port 22 is open to the runner's address
# alone. It fails when Azure makes no machine there.
azure_up() {
  local m="$1" type="$2" rg="$TAG-$1-$3" zone at
  zone="$(azure_zone "$3")"
  echo "$rg" > "$W/azure-rg.$m"; echo "$rg" >> "$W/azure-rgs"
  az group create -n "$rg" -l "$AZ_LOCATION" --tags app=vaultgenome purpose=fleet-ring-kit -o none || return 1
  if ! az vm create -g "$rg" -n "$TAG-$m" -l "$AZ_LOCATION" --zone "$zone" --image "$AZ_IMAGE" --size "$type" \
    --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
    --enable-secure-boot true --enable-vtpm true \
    --public-ip-sku Standard --admin-username vg --ssh-key-values "@$W/keys/kit.pub" \
    --custom-data "$W/keys/user-data-$m" --nsg-rule NONE \
    --query publicIpAddress -o tsv > "$W/ip.$m" 2> "$W/up-$m.err"; then
    log "   $AZ_LOCATION zone $zone makes no $m: $(sed '/^Selecting /d; /^WARNING/d' "$W/up-$m.err" | tr -s '\n ' '  ' | cut -c1-600)"
    return 1
  fi
  azure_allow "$m" runner 100 "22 8445" "$MYIP/32" || return 1
  # Its time of day in UTC: the minute after MAX_RUN minutes from now.
  at="$(python3 -c 'import datetime as d, sys; print((d.datetime.now(d.timezone.utc) + d.timedelta(minutes=int(sys.argv[1]) + 1)).strftime("%H%M"))' "$MAX_RUN")"
  az vm auto-shutdown -g "$rg" -n "$TAG-$m" --time "$at" -o none 2>> "$W/up-$m.err" || return 1
  log "   $m: $type, a Confidential VM, in $AZ_LOCATION zone $zone, at $(cat "$W/ip.$m") (round $3); Azure deallocates it at ${at:0:2}:${at:2:2} UTC"
}
# azure_allow <machine> <rule> <priority> <ports> <address>...: who may reach
# those ports of the machine.
azure_allow() {
  local m="$1" rule="$2" priority="$3" ports nsg rg; read -ra ports <<< "$4"; shift 4
  rg="$(cat "$W/azure-rg.$m")"
  nsg="$(az network nsg list -g "$rg" --query '[0].name' -o tsv)" && [ -n "$nsg" ] || return 1
  az network nsg rule create -g "$rg" --nsg-name "$nsg" -n "$rule" --priority "$priority" --protocol Tcp \
    --destination-port-ranges "${ports[@]}" --source-address-prefixes "$@" --access Allow -o none
}
# azure_drop <resource group>: Azure removes it, with everything in it, while
# the run goes on. No name, nothing to remove.
azure_drop() { [ -z "$1" ] || az group delete -n "$1" --yes --no-wait -o none 2> /dev/null || true; }
azure_rgs() { [ ! -f "$W/azure-rgs" ] || cat "$W/azure-rgs"; }

# open <machine>...: what may reach the machines — port 22, and where a
# custodian answers the operator's console (8445), from the runner alone; the
# API of a server (8443) and a custodian's word (8444) from the run's
# machines alone.
open() {
  local m c port ips=() cidrs
  for m in "$@"; do ips+=("$(cat "$W/ip.$m")/32"); done
  cidrs="$(IFS=,; echo "${ips[*]}")"
  if grep -q '^gcp$' <(for m in "$@"; do cloud_of "$m"; done); then
    gcloud compute firewall-rules create "$TAG-runner" --project "$PROJECT" --allow tcp:22,tcp:8445 --source-ranges "$MYIP/32" --target-tags "$TAG" -q > /dev/null
    gcloud compute firewall-rules create "$TAG-ring" --project "$PROJECT" --allow tcp:8443,tcp:8444 --source-ranges "$cidrs" --target-tags "$TAG" -q > /dev/null
  fi
  if [ -s "$W/aws-sg" ]; then
    for port in 22 8445; do
      aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" \
        --ip-permissions "IpProtocol=tcp,FromPort=$port,ToPort=$port,IpRanges=[{CidrIp=$MYIP/32}]" > /dev/null
    done
    for c in "${ips[@]}"; do
      aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" \
        --ip-permissions "IpProtocol=tcp,FromPort=8443,ToPort=8444,IpRanges=[{CidrIp=$c}]" > /dev/null
    done
  fi
  for m in "$@"; do
    [ "$(cloud_of "$m")" != azure ] || azure_allow "$m" ring 110 "8443 8444" "${ips[@]}"
  done
}

# down: every machine of the run, and every rule, removed; what is left after
# three passes is listed, and the run fails on it. The clouds remove their
# machines side by side: Azure takes longest, is asked first and waited for
# last.
down() {
  local m z rg p left="" pids
  for _ in 1 2 3; do
    for rg in $(azure_rgs); do azure_drop "$rg"; done
    pids=()
    for z in "$W"/zone.*; do
      [ -f "$z" ] || continue
      m="${z##*/zone.}"
      gcloud compute instances delete "$TAG-$m" --project "$PROJECT" --zone "$(cat "$z")" --quiet > /dev/null 2>&1 &
      pids+=("$!")
    done
    for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || true; done
    gcloud compute firewall-rules delete "$TAG-runner" "$TAG-ring" --project "$PROJECT" --quiet > /dev/null 2>&1 || true
    for z in "$W"/aws-id.*; do
      [ -f "$z" ] || continue
      aws ec2 terminate-instances --region "$AWS_REGION" --instance-ids "$(cat "$z")" > /dev/null 2>&1 || true
    done
    if [ -s "$W/aws-sg" ]; then
      for z in "$W"/aws-id.*; do [ -f "$z" ] && aws ec2 wait instance-terminated --region "$AWS_REGION" --instance-ids "$(cat "$z")" 2> /dev/null; done
      aws ec2 delete-security-group --region "$AWS_REGION" --group-id "$(cat "$W/aws-sg")" > /dev/null 2>&1 || true
    fi
    for rg in $(azure_rgs); do az group wait -n "$rg" --deleted --timeout 1800 > /dev/null 2>&1 || true; done
    left="$(remaining)"
    [ -n "$left" ] || break
  done
  echo "${left:-nothing}" > "$EVIDENCE/left-after-the-run.txt"
  [ -z "$left" ]
}
# remaining: what of the run the clouds still list. A cloud that cannot be
# asked is named too: what it holds is not known to be nothing.
remaining() {
  gcloud compute instances list --project "$PROJECT" --filter "name~^$TAG-" --format 'value(name)' 2> /dev/null || echo "Compute Engine's machines, which could not be listed"
  gcloud compute firewall-rules list --project "$PROJECT" --filter "name~^$TAG-" --format 'value(name)' 2> /dev/null || echo "Compute Engine's rules, which could not be listed"
  if [ -s "$W/aws-sg" ]; then
    aws ec2 describe-instances --region "$AWS_REGION" --filters "Name=tag:Name,Values=$TAG-*" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
      --query 'Reservations[].Instances[].InstanceId' --output text 2> /dev/null || echo "EC2's machines, which could not be listed"
    aws ec2 describe-security-groups --region "$AWS_REGION" --filters "Name=group-name,Values=$TAG" \
      --query 'SecurityGroups[].GroupName' --output text 2> /dev/null || echo "EC2's rules, which could not be listed"
  fi
  [ ! -f "$W/azure-rgs" ] || az group list --query "[?starts_with(name, '$TAG-')].name" -o tsv 2> /dev/null || echo "Azure's resource groups, which could not be listed"
}

# --- the channel -----------------------------------------------------------------------------------------------------

SSH_OPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o Compression=yes
  -o ControlMaster=auto -o ControlPersist=30m)
# ssh_to <machine> <command>: the command on the machine, as root.
ssh_to() {
  local m="$1"; shift
  ssh -i "$W/keys/kit" -o UserKnownHostsFile="$W/keys/known_hosts" -o ControlPath="$W/keys/cm-$m" "${SSH_OPTS[@]}" "vg@$(cat "$W/ip.$m")" "sudo bash -c $(printf '%q' "$*")"
}
# close_channel <machine>, close_channels: the run's connection to the
# machine closed, and to every one.
close_channel() { [ ! -S "$W/keys/cm-$1" ] || ssh -o ControlPath="$W/keys/cm-$1" -O exit vg@run 2> /dev/null || true; }
close_channels() { local c; for c in "$W"/keys/cm-*; do close_channel "${c##*/cm-}"; done; }
# known <machine>: the host key the run gave the machine is the one ssh
# knows it by.
known() { echo "$(cat "$W/ip.$1") $(cut -d' ' -f1,2 "$W/keys/host-$1.pub")" >> "$W/keys/known_hosts"; }
# published <machine>: on Compute Engine, should the machine's guest agent
# make host keys of its own at the first boot, the one it publishes in the
# machine's guest attributes, read through Compute Engine's API as gcloud's
# own ssh reads it: ssh knows the machine by that one too.
published() {
  local key line
  [ -f "$W/zone.$1" ] || return 0
  key="$(gcloud compute instances get-guest-attributes "$TAG-$1" --project "$PROJECT" --zone "$(cat "$W/zone.$1")" \
    --query-path=hostkeys/ssh-ed25519 --format='value(value)' 2> /dev/null || true)"
  [ -n "$key" ] || return 0
  # The attribute holds the key's base64 alone, or with its type.
  line="$(cat "$W/ip.$1") ssh-ed25519 ${key#ssh-ed25519 }"
  grep -qxF "$line" "$W/keys/known_hosts" || { echo "$line" >> "$W/keys/known_hosts"; note "$1: its guest agent published a host key of its own"; }
}
# reach <machine>: the machine answers over ssh, by a host key the run knows.
reach() { ssh_to "$1" true 2> /dev/null || { published "$1"; return 1; }; }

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
  # What is left of a unit that ended by a failure bars its name.
  ssh_to "$m" "mkdir -p $HOME_ON/live && { systemctl reset-failed vg-$d.service 2> /dev/null; systemd-run --unit vg-$d -p WorkingDirectory=$HOME_ON \
    -p StandardOutput=append:$HOME_ON/live/$d.out -p StandardError=append:$HOME_ON/live/$d.log $q; }" > /dev/null
  # One that is started again is watched from now on.
  touch "$W/units" && sed -i.was "/^$m@$d /d" "$W/units"
  echo "$m@$d $(date +%s)" >> "$W/units"
}
destroy() {
  # Nothing of the machine says anything more, as of a machine that is lost:
  # its kernel crashes (sysrq c), and it is removed when the run ends, on
  # the record, or ended by its cloud at the end of its time. On EC2, where
  # nothing of the cloud ends a machine whose kernel crashed, it powers off
  # at once (sysrq o), and EC2 terminates it.
  local how=c said="its kernel crashed (sysrq c)"
  [ ! -f "$W/aws-id.$1" ] || { how=o; said="it powered off at once (sysrq o), and EC2 terminates it"; }
  ssh_to "$1" "echo 1 > /proc/sys/kernel/sysrq; echo $how > /proc/sysrq-trigger" > /dev/null 2>&1 &
  touch "$W/$1/destroyed"; note "$1 destroyed: $said"
}
hold() { ssh_to "$1" "systemctl kill --signal=SIGSTOP 'vg-*.service'"; note "$1 held still"; }
let_go() { ssh_to "$1" "systemctl kill --signal=SIGCONT 'vg-*.service'"; note "$1 let go"; }
stop_machine() { touch "$W/$1/stopped"; ssh_to "$1" "systemctl stop 'vg-*.service'" || true; }
# alive: every daemon of the run runs still, by the mirror's word of the
# machine's units, but those of a machine the run stopped, destroyed, or
# expects to end; a daemon started in the last twenty seconds the mirror
# may not know yet. And the operator's console, on this workstation.
alive() {
  local u at m d
  alive_here || return 1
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
          --include='armed.json' --include='config.json' --include='live/pip-freeze.txt' \
          --include='live/*.log' --include='live/*.out' --include='live/*.json' --include='live/*.jsonl' --exclude='*' --prune-empty-dirs \
          "vg@$(cat "$W/ip.$m"):$HOME_ON/" "$W/$m/" 2> "$W/mirror-$m.err" || true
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
