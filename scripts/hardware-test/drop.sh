# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What the clean-ups of the kits have in common. The run.sh of a kit sources it,
# or end.sh does. Nothing here ends a clean-up: what could not be deleted is
# said, and the rest goes on.
#
#   cleaning KIT             is what each clean-up begins with. KIT is the folder
#                            of the kit. From there on the script goes on to its
#                            end: a second Ctrl-C, or a window that is closed,
#                            would leave a machine behind. When nobody reads what
#                            it prints any more, its words go into
#                            evidence/cleanup.log of the kit.
#   drop WHAT COMMAND...     deletes WHAT, a bucket, a rule or a key pair, by
#                            COMMAND. It asks DROP_TRIES times at most (once
#                            unless set), ten seconds apart. What is gone already
#                            counts as deleted.
#   drop_vm GROUP VM ANSWER  deletes a VM at Azure, and then its disk, network
#                            card, address, rules and network: in two rounds,
#                            because one of them holds another. ANSWER is the file
#                            with what `az vm create` answered. Where it is empty,
#                            the run was stopped in that call: Azure goes on by
#                            itself, and the VM is looked for during a minute.
#   vm_by_hand GROUP VM      prints the command that does the same later, for a
#                            VM that is left for a look.
#   ec2_named REGION NAME    prints the id of the EC2 instance of that name, if one
#                            starts or runs. It is for a run that was stopped while
#                            it asked for the instance, and so has no id of it.

cleaning() {
  set +e
  trap '' INT TERM HUP PIPE
  sleep 1 # the signal that ends the run ends its reader too
  echo 2>/dev/null || { mkdir -p "$1/evidence"; exec >> "$1/evidence/cleanup.log" 2>&1; date -u; }
}

drop() {
  local what="$1" said try; shift
  for ((try = 1; ; try++)); do
    said="$("$@" 2>&1 >/dev/null)" && return 0
    # How gcloud compute, gcloud storage, az and aws say that it is gone.
    case "$said" in *"was not found"* | *"not found: 404"* | *"matched no objects"* | *NotFound*) return 0 ;; esac
    [ "$try" -lt "${DROP_TRIES:-1}" ] || break
    sleep 10
  done
  printf '%s\n' "$said" | tail -3
  echo "WARNING: $what is not deleted; delete it by hand"
}

drop_vm() {
  local said try id left
  for ((try = 1; ; try++)); do
    said="$(az vm delete -g "$1" -n "$2" --yes 2>&1 >/dev/null)" && break
    case "$said" in
      *NotFound*) [ ! -s "$3" ] && [ "$try" -lt 7 ] || break; sleep 10 ;;
      *) printf '%s\n' "$said" | tail -3; echo "WARNING: $2 may still run; delete it by hand"; LEFT=1; break ;;
    esac
  done
  for _ in 1 2; do
    for id in $(az resource list -g "$1" --query "[?contains(name, '$2')].id" -o tsv 2>/dev/null | sort); do
      az resource delete --ids "$id" >/dev/null 2>&1 || true
    done
  done
  left="$(az resource list -g "$1" --query "[?contains(name, '$2')].name" -o tsv 2>/dev/null)" || left="not known"
  [ -z "$left" ] || echo "WARNING: left of $2 in the resource group $1: $(printf '%s' "$left" | tr '\n' ' '); delete it by hand"
}

vm_by_hand() {
  printf '%s' "bash -c '. \"\$0\" && drop_vm $1 $2 \"\$0\"' '$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/drop.sh'"
}

ec2_named() {
  local id
  # An instance made a moment ago may not be listed yet.
  for _ in 1 2 3; do
    id="$(aws ec2 describe-instances --region "$1" --filters "Name=tag:Name,Values=$2" "Name=instance-state-name,Values=pending,running" \
      --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null)" \
      || { echo "WARNING: an instance named $2 may run in $1; look for it and terminate it by hand" >&2; return 1; }
    [ -z "$id" ] || break
    sleep 5
  done
  printf '%s' "$id"
}
