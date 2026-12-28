# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit in three clouds: what run.sh does beyond
# Compute Engine when its layout is three-clouds. run.sh sources this
# file; it reads run.sh's names (PROJECT, LOW, BUILD, EVIDENCE, HERE,
# FAILOVER, BUCKET, MODE, TAG, RULE) and uses its log(), custodian() and
# zone_of().
#
#   R1  custodian 1   Compute Engine, with its vTPM (gcp-sev-snp-vtpm):
#                     run.sh boots it, as it boots the primary and the
#                     standby
#   R2  custodian 2   an EC2 instance with AMD SEV-SNP (aws-sev-snp)
#   R3  custodian 3   an Azure Confidential VM on AMD SEV-SNP
#                     (azure-sev-snp)
#   the postman       a plain machine on Compute Engine (postman.sh): it
#                     starts R2 and R3 and carries the run's store to them
#                     and back
#
# What a run makes in each account, and deletes with it:
#
#   AWS     one instance and one security group
#   Azure   one resource group — a virtual machine and what one comes with
#   Google  one machine more, and two firewall rules more
#
# The workstation speaks to R2 and R3 through their clouds' APIs alone. The
# ssh between the postman and them is under keys made here for the run:
# the postman's own, and a host key for each of the two, which the machine
# is created with — so the postman knows whom it speaks to before the
# first word, and takes no host key on first sight.
#
# Who may reach what, from outside each cloud's own network:
#
#   R2, R3 port 22     from the postman's address
#   R2, R3 port 8444   from the primary's and the standby's addresses: a
#                      sentinel asks a custodian for its word there; and
#                      from the addresses of the two other custodians: the
#                      custodians ask each other whether they are there —
#                      and, in part two, from the machine of the reserve's,
#                      which comes in among them
#   R1, R4 port 8444   from the same addresses — the policy names for each
#                      the one address all of them reach
#   the standby 8443   from the addresses of the three custodians and the
#                      reserve; so the next standby, C, in part two
#
# shellcheck shell=bash
# shellcheck disable=SC2034  # the names below are read by run.sh

AWS_REGION="${VG_AWS_REGION:-us-east-2}"
AWS_TYPE="${VG_AWS_TYPE:-m6a.large}"
AZ_LOCATION="${VG_AZURE_LOCATION:-westeurope}"
# Which host a machine is placed on is Azure's to choose, and the
# admission refuses one whose chip firmware is below AMD's floor (lib.sh,
# admit; ADR 0033). The size is the one the deploy kit's records were made
# on (../azure-deploy): on 2026-11-20 four machines of the size below it,
# Standard_DC2as_v5, in two regions, each stood on a host under that
# floor, and the two of this size did not.
AZ_SIZE="${VG_AZURE_SIZE:-Standard_DC4as_v5}"
# The zone, where one is named: the hosts of one zone of a region can meet
# that floor while another's do not — in westeurope on 2026-11-28 the
# hosts of zone 1 ran the SNP firmware 0x1C, those of zones 2 and 3 0x17 —,
# and where none is named Azure chooses the zone as well.
AZ_ZONE="${VG_AZURE_ZONE:-}"
AZ_IMAGE="${VG_AZURE_IMAGE:-Canonical:ubuntu-24_04-lts:cvm:latest}"
AZ_ADMIN=vg
ZONES_P="${VG_ZONES_P:-europe-west3-a,europe-west3-b,europe-west3-c}"
POSTMAN="vg-aq-postman-$LOW"
AZ_RG="vg-aq-$LOW"
AWS_ID=""; AWS_SG=""; CREATED_AZ=0; CREATED_RULE_IN=0; CREATED_RULE_R=0
R2_IP=""; R3_IP=""

# afar_keys: the keys of the path between the postman and the two
# custodians, and the cloud-config each of the two is created with: its
# host key, and the postman's key as the one that may come in.
afar_keys() {
  local i
  ssh-keygen -q -t ed25519 -N '' -C "vg-aq-postman-$LOW" -f "$BUILD/postman-key"
  for i in 2 3; do
    ssh-keygen -q -t ed25519 -N '' -C "vg-aq-custodian-$i-$LOW" -f "$BUILD/host-$i"
    { echo '#cloud-config'
      echo 'ssh_deletekeys: true'
      echo 'ssh_keys:'
      echo '  ed25519_private: |'
      sed 's/^/    /' "$BUILD/host-$i"
      echo "  ed25519_public: $(cat "$BUILD/host-$i.pub")"
      echo 'ssh_authorized_keys:'
      echo "  - $(cat "$BUILD/postman-key.pub")"
    } > "$BUILD/user-data-$i"
  done
}

# aws_up: custodian 2's machine. No key pair is made: the one key that may
# come in is in the cloud-config. Nothing may come in at all until the
# postman's address is known (afar_ssh).
aws_up() {
  local ami vpc
  ami="$(aws ssm get-parameter --region "$AWS_REGION" --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)"
  vpc="$(aws ec2 describe-vpcs --region "$AWS_REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
  AWS_SG="$(aws ec2 create-security-group --region "$AWS_REGION" --group-name "vg-aq-$LOW" --description "authority-quorum kit, one run: custodian 2" --vpc-id "$vpc" --query GroupId --output text)"
  AWS_ID="$(aws ec2 run-instances --region "$AWS_REGION" --image-id "$ami" --instance-type "$AWS_TYPE" --cpu-options AmdSevSnp=enabled \
    --security-group-ids "$AWS_SG" --associate-public-ip-address --user-data "file://$BUILD/user-data-2" \
    --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":24,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$(custodian 2)},{Key=app,Value=vaultgenome},{Key=purpose,Value=authority-quorum-kit}]" \
    --query 'Instances[0].InstanceId' --output text)"
  aws ec2 wait instance-running --region "$AWS_REGION" --instance-ids "$AWS_ID"
  R2_IP="$(aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
  log "   $(custodian 2): $AWS_TYPE with AmdSevSnp enabled in $AWS_REGION ($AWS_ID), at $R2_IP"
}

# azure_up: custodian 3's machine, in a resource group of the run's own.
azure_up() {
  az group create -n "$AZ_RG" -l "$AZ_LOCATION" --tags app=vaultgenome purpose=authority-quorum-kit -o none
  CREATED_AZ=1
  R3_IP="$(az vm create -g "$AZ_RG" -n "$(custodian 3)" -l "$AZ_LOCATION" ${AZ_ZONE:+--zone "$AZ_ZONE"} --image "$AZ_IMAGE" --size "$AZ_SIZE" \
    --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
    --enable-secure-boot true --enable-vtpm true \
    --public-ip-sku Standard --admin-username "$AZ_ADMIN" --ssh-key-values "@$BUILD/postman-key.pub" \
    --custom-data "$BUILD/user-data-3" --nsg-rule NONE \
    --query publicIpAddress -o tsv)"
  log "   $(custodian 3): $AZ_SIZE, a Confidential VM, in $AZ_LOCATION${AZ_ZONE:+ zone $AZ_ZONE} (resource group $AZ_RG), at $R3_IP"
}

# nsg: the network security group Azure made for custodian 3's machine
nsg() { az network nsg list -g "$AZ_RG" --query "[?contains(name, '$(custodian 3)')].name | [0]" -o tsv; }

# postman_up: the postman's machine, which is told the two custodians by
# their addresses, their clouds and the families of their chips, and
# their host keys.
postman_up() {
  local z
  printf '2 ubuntu@%s aws aws-sev-snp\n3 %s@%s azure azure-sev-snp %s\n' "$R2_IP" "$AZ_ADMIN" "$R3_IP" "$(cat "$ROOT/deploy/azure/accept-without.txt")" > "$BUILD/remotes"
  { echo "$R2_IP $(cut -d' ' -f1-2 "$BUILD/host-2.pub")"; echo "$R3_IP $(cut -d' ' -f1-2 "$BUILD/host-3.pub")"; } > "$BUILD/known_hosts"
  for z in ${ZONES_P//,/ }; do
    if gcloud compute instances create "$POSTMAN" --project "$PROJECT" --zone "$z" --machine-type e2-small \
        --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 20GB \
        --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-mode=$MODE" \
        --metadata-from-file "vg-common=$FAILOVER/common.sh,vg-lib=$HERE/lib.sh,vg-custodian=$HERE/custodian.sh,vg-postbox=$HERE/postbox.sh,vg-remotes=$BUILD/remotes,vg-ssh-key=$BUILD/postman-key,vg-known-hosts=$BUILD/known_hosts,startup-script=$HERE/postman.sh" >/dev/null 2>"$BUILD/boot.err"; then
      echo "$z" > "$BUILD/zone.$POSTMAN"; log "   $POSTMAN in $z (e2-small, no chip: it holds no key)"; return 0
    fi
    log "   $z refused $POSTMAN: $(tr -s '\n ' '  ' < "$BUILD/boot.err" | cut -c1-300)"
    gcloud compute instances delete "$POSTMAN" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>&1 || true
  done
  log "   no zone of $ZONES_P would create $POSTMAN"; return 1
}

# ext_ip <machine>: the address a Compute Engine machine of the run is seen at from outside
ext_ip() { gcloud compute instances describe "$1" --project "$PROJECT" --zone "$(zone_of "$1")" --format='value(networkInterfaces[0].accessConfigs[0].natIP)'; }

# afar_ssh: the two custodians take ssh from the postman's address, and from no other.
afar_ssh() {
  local p; p="$(ext_ip "$POSTMAN")"
  aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$AWS_SG" --protocol tcp --port 22 --cidr "$p/32" >/dev/null
  az network nsg rule create -g "$AZ_RG" --nsg-name "$(nsg)" -n postman-ssh --priority 1000 --direction Inbound --access Allow --protocol Tcp \
    --source-address-prefixes "$p/32" --destination-port-ranges 22 -o none
  log "   ssh to $(custodian 2) and $(custodian 3): from the postman at $p, and from nowhere else"
}

# afar_words: a sentinel reaches the three custodians for their words —
# the primary's, and the standby's own once it goes on; each custodian
# reaches the two others, to ask whether they are there; and the three
# custodians reach the standby. A custodian is reached at the address the
# policy names for it, the same from everywhere.
afar_words() {
  local a b r1 r4="" s ranges
  a="$(ext_ip "$PRIMARY")"; b="$(ext_ip "$STANDBY")"; r1="$(ext_ip "$(custodian 1)")"
  # The machine of the reserve, where the policy names one (part two).
  for s in ${SPARES:-}; do r4="$(ext_ip "$(custodian "$s")")"; done
  ranges="{CidrIp=$a/32},{CidrIp=$b/32},{CidrIp=$r1/32},{CidrIp=$R3_IP/32}"
  [ -z "$r4" ] || ranges="$ranges,{CidrIp=$r4/32}"
  aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$AWS_SG" \
    --ip-permissions "IpProtocol=tcp,FromPort=8444,ToPort=8444,IpRanges=[$ranges]" >/dev/null
  local from_az=("$a/32" "$b/32" "$r1/32" "$R2_IP/32"); [ -z "$r4" ] || from_az+=("$r4/32")
  az network nsg rule create -g "$AZ_RG" --nsg-name "$(nsg)" -n custodian-word --priority 1010 --direction Inbound --access Allow --protocol Tcp \
    --source-address-prefixes "${from_az[@]}" --destination-port-ranges 8444 -o none
  gcloud compute firewall-rules create "$RULE-in" --project "$PROJECT" --network default --direction INGRESS --action allow \
    --rules tcp:8443 --source-ranges "$r1/32,$R2_IP/32,$R3_IP/32${r4:+,$r4/32}" --target-tags "$TAG-b" >/dev/null
  CREATED_RULE_IN=1
  gcloud compute firewall-rules create "$RULE-r" --project "$PROJECT" --network default --direction INGRESS --action allow \
    --rules tcp:8444 --source-ranges "$a/32,$b/32,$R2_IP/32,$R3_IP/32" --target-tags "$TAG-r" >/dev/null
  CREATED_RULE_R=1
  [ -z "$r4" ] || log "   the machine of the reserve ($r4) among them: R2 and R3 take it on 8444, the standbys on 8443, and it is asked on 8444 as custodian 1 is (rule $RULE-r)"
  log "   port 8444 of each custodian: from the primary ($a), the standby ($b) and the two other custodians ($r1, $R2_IP, $R3_IP; rule $RULE-r for $(custodian 1)); port 8443 of the standby: from the three custodians (rule $RULE-in)"
}

# afar_machines: the lines of machines.txt for what stands outside Compute Engine's SEV-SNP machines
afar_machines() {
  echo "custodian-2=$(custodian 2) cloud=aws region=$AWS_REGION machine=$AWS_TYPE ip=$R2_IP"
  echo "custodian-3=$(custodian 3) cloud=azure location=$AZ_LOCATION zone=${AZ_ZONE:-chosen-by-azure} machine=$AZ_SIZE ip=$R3_IP resource-group=$AZ_RG"
  echo "postman=$POSTMAN zone=$(zone_of "$POSTMAN") machine=e2-small ip=$(ext_ip "$POSTMAN")"
  echo "aws: instance $AWS_ID and security group $AWS_SG (deleted with the run); azure: resource group $AZ_RG (deleted with the run)"
}

# afar_records [<suffix>]: what each cloud says of the custodian's machine
# that stands in it — nothing that names the account. Taken once the three
# custodians are admitted, while each machine stands (custodian-N-
# instance.txt, what the checks read), and again at the end of the run
# (custodian-N-instance-end.txt), when one may have been lost: a machine
# lost in part two's second loss is terminated by then, and EC2 says so.
afar_records() {
  local sfx="${1:-}"
  aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" \
    --query 'Reservations[0].Instances[0].{type:InstanceType,zone:Placement.AvailabilityZone,ami:ImageId,sevsnp:CpuOptions.AmdSevSnp,boot:CurrentInstanceBootMode,state:State.Name,launched:LaunchTime}' \
    --output json > "$EVIDENCE/custodian-2-instance$sfx.txt" 2>&1 || true
  az vm show -g "$AZ_RG" -n "$(custodian 3)" -d \
    --query '{name:name,location:location,size:hardwareProfile.vmSize,securityType:securityProfile.securityType,secureBoot:securityProfile.uefiSettings.secureBootEnabled,vtpm:securityProfile.uefiSettings.vTpmEnabled,osDiskEncryption:storageProfile.osDisk.managedDisk.securityProfile.securityEncryptionType,image:storageProfile.imageReference.{publisher:publisher,offer:offer,sku:sku,version:exactVersion},state:powerState,created:timeCreated}' \
    -o json > "$EVIDENCE/custodian-3-instance$sfx.txt" 2>&1 || true
}

# afar_trace: on a run that did not pass, what EC2 kept of custodian 2's
# console — without the number of the account. The machine's own agents
# print it there (the SSM agent, when it finds no role for itself), and a
# record names no account: the number is asked of AWS and taken out, and a
# console whose account could not be asked is not kept. (Azure keeps a
# console only with boot diagnostics, which the run does not set up:
# custodian 3's trace is its own record, if it sent one.)
afar_trace() {
  local out="$EVIDENCE/custodian-2-serial-console.txt" account
  [ -n "$AWS_ID" ] || return 0
  account="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" || return 0
  case "$account" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
    *) return 0 ;;
  esac
  aws ec2 get-console-output --region "$AWS_REGION" --instance-id "$AWS_ID" --latest --query Output --output text 2>/dev/null \
    | sed "s/$account/(the account's number)/g" | runner_out > "$out" || true
  { [ -s "$out" ] && ! names_the_runner "$out"; } || rm -f "$out"
}

# afar_destroy <custodian index>: that custodian's machine outside Compute
# Engine, lost at the second loss of part two (it powers itself off as a
# lost machine does: lib.sh, lost): seen stopped in its cloud's API, and
# deleted, on the record — as run.sh's destroy does on Compute Engine. What
# a cloud's command line says when it fails is not put in the record: an
# error of the AWS one can name the account; it goes to the run's own
# folder.
afar_destroy() {
  local st
  case "$1" in
    2)
      echo "machine=$(custodian 2) cloud=aws region=$AWS_REGION instance=$AWS_ID"
      for _ in $(seq 1 60); do
        st="$(aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" --query 'Reservations[0].Instances[0].State.Name' --output text 2>>"$BUILD/afar-destroy.err" | head -1)"
        echo "$(now) state=${st:-not read}"
        case "$st" in stopped|terminated) break ;; esac
        sleep 2
      done
      echo "$(now) terminate: the instance and its volume"
      aws ec2 terminate-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" --query 'TerminatingInstances[0].CurrentState.Name' --output text 2>>"$BUILD/afar-destroy.err" | sed 's/^/  /'
      aws ec2 wait instance-terminated --region "$AWS_REGION" --instance-ids "$AWS_ID" 2>>"$BUILD/afar-destroy.err"
      echo "$(now) after terminate: $(aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" --query 'Reservations[0].Instances[0].State.Name' --output text 2>>"$BUILD/afar-destroy.err" | head -1)" ;;
    3)
      echo "machine=$(custodian 3) cloud=azure location=$AZ_LOCATION resource-group=$AZ_RG"
      for _ in $(seq 1 60); do
        st="$(az vm get-instance-view -g "$AZ_RG" -n "$(custodian 3)" --query "instanceView.statuses[?starts_with(code, 'PowerState/')].code | [0]" -o tsv 2>>"$BUILD/afar-destroy.err" | head -1)"
        echo "$(now) state=${st:-not read}"
        case "$st" in PowerState/stopped|PowerState/deallocated) break ;; esac
        sleep 2
      done
      echo "$(now) delete: the virtual machine"
      az vm delete -g "$AZ_RG" -n "$(custodian 3)" --yes -o none 2>>"$BUILD/afar-destroy.err"
      echo "$(now) after delete: $(az vm show -g "$AZ_RG" -n "$(custodian 3)" --query provisioningState -o tsv 2>/dev/null || echo gone)" ;;
    *) echo "afar_destroy: custodian $1 stands on Compute Engine" ;;
  esac
}

# afar_down: everything of the run outside Compute Engine's own cleanup —
# asked to go; run.sh's cleanup asks again while afar_left names anything.
afar_down() {
  if [ -n "$AWS_ID" ]; then
    aws ec2 terminate-instances --region "$AWS_REGION" --instance-ids "$AWS_ID" >/dev/null 2>>"$BUILD/cleanup.err"
    aws ec2 wait instance-terminated --region "$AWS_REGION" --instance-ids "$AWS_ID" >/dev/null 2>>"$BUILD/cleanup.err"
  fi
  [ -z "$AWS_SG" ] || aws ec2 delete-security-group --region "$AWS_REGION" --group-id "$AWS_SG" >/dev/null 2>>"$BUILD/cleanup.err"
  [ "$CREATED_AZ" != 1 ] || az group delete -n "$AZ_RG" --yes >/dev/null 2>>"$BUILD/cleanup.err"
  [ "$CREATED_RULE_IN" != 1 ] || gcloud compute firewall-rules delete "$RULE-in" --project "$PROJECT" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
  [ "$CREATED_RULE_R" != 1 ] || gcloud compute firewall-rules delete "$RULE-r" --project "$PROJECT" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
}

# afar_left: what of the run still stands outside Compute Engine's
# machines, by each cloud's own answer; nothing when nothing does. An
# answer that could not be had is said, and counts as something left.
afar_left() {
  local out
  out="$(aws ec2 describe-instances --region "$AWS_REGION" --filters "Name=tag:Name,Values=$(custodian 2)" "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null)" || out="aws-instances-not-read"
  [ -z "$out" ] || echo "$out"
  out="$(aws ec2 describe-security-groups --region "$AWS_REGION" --filters "Name=group-name,Values=vg-aq-$LOW" --query 'SecurityGroups[].GroupId' --output text 2>/dev/null)" || out="aws-security-groups-not-read"
  [ -z "$out" ] || echo "$out"
  out="$(az group exists -n "$AZ_RG" 2>/dev/null)" || out="azure-not-read"
  case "$out" in false) ;; true) echo "azure-resource-group:$AZ_RG" ;; *) echo "azure-not-read" ;; esac
  out="$(gcloud compute firewall-rules list --project "$PROJECT" --filter="name=$RULE-in OR name=$RULE-r" --format='value(name)' 2>/dev/null)" || out="gcp-rule-not-read"
  [ -z "$out" ] || echo "$out"
}
