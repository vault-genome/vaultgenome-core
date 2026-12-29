#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Removes what `KEEP_DIR=... run.sh` left up: both instances, their key pairs and
# their security groups. It ends with 4 when an instance may still be there.
# Usage: destroy.sh KEPT.ENV
set -euo pipefail
ENV_FILE="${1:?usage: destroy.sh KEPT.ENV}"
# shellcheck disable=SC1090
. "$ENV_FILE"
# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$(dirname "$0")/../drop.sh"
LEFT=0
for s in "$REGION_A $ID_A $SG_A" "$REGION_B $ID_B $SG_B"; do
  # shellcheck disable=SC2086
  set -- $s
  # A failure in one region does not keep the server of the other.
  aws ec2 terminate-instances --region "$1" --instance-ids "$2" >/dev/null || true
  aws ec2 wait instance-terminated --region "$1" --instance-ids "$2" || true
  state="$(aws ec2 describe-instances --region "$1" --filters "Name=instance-id,Values=$2" --query 'Reservations[].Instances[].State.Name' --output text)" || state="not known"
  drop "the key pair $NAME in $1" aws ec2 delete-key-pair --region "$1" --key-name "$NAME"
  DROP_TRIES=12 drop "the security group $3" aws ec2 delete-security-group --region "$1" --group-id "$3"
  case "$state" in
    ''|terminated) echo "removed the server in $1";;
    *) echo "WARNING: $2 in $1 may still run ($state); terminate it by hand"; LEFT=4;;
  esac
done
exit "$LEFT"
