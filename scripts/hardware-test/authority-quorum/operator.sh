#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's OPERATOR: what a person of the organisation
# does, where the kit is run from and on none of the five machines. The
# operator's key signs the policy and the stop list; no custodian holds
# it.
#
#   operator.sh keys <dir> <acpctl> <keygen>
#       the operator's key; a stop list that stops nothing; and the
#       deployment's transport material — the standby's TLS pair, the
#       client pair the custodians reach it with, their CA and the token.
#       Transport only: what a custodian releases, and to whom, rests on
#       signatures and on the chips' reports, not on these.
#
#   operator.sh policy <dir> <acpctl> <tee kind> <gate> <silence> [<decision life> [<quarantine> [<trigger> [<stopped grace> [<lost after>]]]]]
#       signs the failover policy from what the machines handed over, read
#       from <dir>/in: custodian-{1,2,3}/identity.json, endpoint and place;
#       standby/destination.json; primary/sentinel.pem,
#       sentinel-identity.json and sentinel-arm.json. Three custodians, a
#       threshold of two. The policy names what the sentinel's tripwires
#       were armed with (ADR 0043): the primary armed them before it
#       handed over, and said the arming's digest.
#       When the standby handed over a sentinel of its own
#       (standby/sentinel.pem and sentinel-identity.json), the policy
#       names it: the standby goes on by itself after a restore. With a
#       decision life the policy says how long a custodian's decision is
#       open; without one it is the policy's own fifteen minutes. With a
#       quarantine it distrusts what was sealed that long before the
#       trigger; without one, nothing. The trigger is `silence` — a
#       heartbeat that stops, and no compromise report — unless it is
#       given as `report`: then a compromise report is a trigger too. A
#       sentinel that said `stopped` stands the custodians down for the
#       stopped grace, sixty seconds unless it is given. With `lost after`
#       the policy says how long a custodian goes without an answer of
#       another before it holds it lost (ADR 0042, decision 8); without
#       it, the policy's own five minutes.
#       Writes <dir>/failover.json and <dir>/failover-verify.txt, and —
#       when the custodians handed over certificates for their answers —
#       <dir>/word-cas.pem: what a sentinel verifies the custodians'
#       endpoints under, and each custodian those of the others.
#       And it says, in <dir>/anchors.json, what verifies a report of each
#       family of chip the policy names (lib.sh, the registry of
#       verifiers): the one document every machine that verifies builds
#       its registry from. A custodian's directory may hold `product` —
#       the AMD product line of its chip, where the host chooses it; with
#       VG_GCE_PROJECT set, a Compute Engine instance of a family with a
#       vTPM is held to that project.
#
#   operator.sh next <dir> <acpctl> <tee kind> <gate> <silence> [<stopped grace> [<lost after>]]
#       signs the next policy (vg-mode=replace, part two of the kit; operator
#       runbook 07, section 6): one policy gives one failover, and after it
#       the operator signs the next. Serial 2: the primary is the standby that
#       went on — standby/sentinel.pem, sentinel-identity.json and
#       sentinel-arming, the arming its sentinel stands on —; the standby is
#       the next one, standby-c/destination.json; the custodians are the set
#       in force, by place, as next/set.txt names them ("<place> <directory
#       under in>"). A threshold of two; no standby sentinel. Writes
#       <dir>/failover-2.json, failover-2-verify.txt, anchors-2.json and,
#       where the machines handed over certificates, word-cas-2.pem.
set -euo pipefail
CMD="${1:?usage: operator.sh keys|policy <dir> ...}"
OP="${2:?usage: operator.sh keys|policy <dir> ...}"
ACPCTL="${3:?the path of acpctl}"
j() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }
# The anchors are written the one way the kit has for them.
# shellcheck source=lib.sh
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

case "$CMD" in
keys)
  KEYGEN="${4:?the path of keygen}"
  mkdir -p "$OP/transport"
  "$ACPCTL" stop keygen --out "$OP/operator.seed" --pub "$OP/operator.pem" > /dev/null
  "$ACPCTL" stop issue --key "$OP/operator.seed" --kid operator-1 --serial 1 --out "$OP/stop.json" > /dev/null
  "$KEYGEN" -out "$OP/tree" -quiet
  cp "$OP/tree/sagvd/tls/server.crt" "$OP/tree/sagvd/tls/server.key" "$OP/tree/shared/tls/ca.crt" \
     "$OP/tree/acp-compute/tls/client.crt" "$OP/tree/acp-compute/tls/client.key" "$OP/transport/"
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$OP/transport/xcc_token"
  chmod 600 "$OP/operator.seed" "$OP/transport/server.key" "$OP/transport/client.key" "$OP/transport/xcc_token"
  ;;
policy)
  # (No apostrophe in these: bash 3.2, which macOS still ships, reads one inside a quoted expansion as a quote.)
  KIND="${4:?the TEE kind of the machines}"
  GATE="${5:?the gate verdict the receipt must carry}"
  SILENCE="${6:?how long a silent heartbeat is a loss}"
  LIFE="${7:-}"
  QUARANTINE="${8:-}"
  TRIGGER="${9:-silence}"
  GRACE="${10:-60s}"
  LOST_AFTER="${11:-}"
  IN="$OP/in"
  ARMING="$(j "$IN/primary/sentinel-arm.json" 'd["arming"]')"
  PMEAS="$(j "$IN/primary/sentinel-identity.json" 'd["measurement_hex"]')"
  DEST="$(j "$IN/standby/destination.json" 'd["endpoint"]')"
  DMEAS="$(j "$IN/standby/destination.json" 'd["measurement_hex"]')"
  args=(failover issue --key "$OP/operator.seed" --kid operator-1 --serial 1
    --sentinel-pub "$IN/primary/sentinel.pem" --sentinel-arming "$ARMING" --primary-kind "$KIND" --primary-measurement "$PMEAS"
    --standby-kind "$KIND" --standby-endpoint "$DEST" --standby-measurement "$DMEAS"
    --heartbeat-timeout "$SILENCE" --stopped-grace "$GRACE" --require-gate "$GATE"
    --threshold 2 --retain-generations 2
    --reason "authority-quorum drill: the primary and one custodian are lost at once; two custodians each decide and each release a share, and the standby assembles the key")
  [ "$TRIGGER" = report ] || args+=(--no-compromise-trigger)
  if [ "$KIND" = simulated ]; then
    # A simulated primary's reports are verified under the key its identity names.
    j "$IN/primary/sentinel-identity.json" 'd["attestor_public_key_pem"]' > "$OP/primary-attestor.pem"
    args+=(--primary-attestor-pub "$OP/primary-attestor.pem")
  fi
  if [ -s "$IN/standby/sentinel.pem" ]; then
    args+=(--standby-sentinel-pub "$IN/standby/sentinel.pem" --standby-sentinel-measurement "$(j "$IN/standby/sentinel-identity.json" 'd["measurement_hex"]')")
    if [ "$KIND" = simulated ]; then
      j "$IN/standby/sentinel-identity.json" 'd["attestor_public_key_pem"]' > "$OP/standby-sentinel-attestor.pem"
      args+=(--standby-sentinel-attestor-pub "$OP/standby-sentinel-attestor.pem")
    fi
  fi
  : > "$OP/word-cas.pem"
  MACHINES=("$IN/custodian-1" "$IN/custodian-2" "$IN/custodian-3")
  for i in 1 2 3; do
    args+=(--custodian "identity=$IN/custodian-$i/identity.json,endpoint=$(cat "$IN/custodian-$i/endpoint"),place=$(cat "$IN/custodian-$i/place")")
    [ ! -s "$IN/custodian-$i/word.crt" ] || cat "$IN/custodian-$i/word.crt" >> "$OP/word-cas.pem"
  done
  # The policy's reserve, where the run has one (vg-mode=replace,
  # replace-alone): the machine that takes the place of a custodian that is
  # lost, named as a custodian is, and held to its chip as one is.
  for d in "$IN"/reserve-*; do
    [ -d "$d" ] || continue
    args+=(--reserve "identity=$d/identity.json,endpoint=$(cat "$d/endpoint"),place=$(cat "$d/place")")
    [ ! -s "$d/word.crt" ] || cat "$d/word.crt" >> "$OP/word-cas.pem"
    MACHINES+=("$d")
  done
  [ -s "$OP/word-cas.pem" ] || rm -f "$OP/word-cas.pem"
  [ -z "$LIFE" ] || args+=(--decision-life "$LIFE")
  [ -z "$QUARANTINE" ] || args+=(--quarantine "$QUARANTINE")
  [ -z "$LOST_AFTER" ] || args+=(--lost-after "$LOST_AFTER")
  anchors_file "$OP/anchors.json" "$IN/standby/destination.json" "${MACHINES[@]}"
  "$ACPCTL" "${args[@]}" --out "$OP/failover.json" > "$OP/failover-issue.txt"
  "$ACPCTL" failover verify --in "$OP/failover.json" --pubkey "$OP/operator.pem" --kid operator-1 > "$OP/failover-verify.txt"
  ;;
next)
  # (No apostrophe in these: bash 3.2 reads one inside a quoted expansion as a quote.)
  KIND="${4:?the TEE kind of the machines}"
  GATE="${5:?the gate verdict the receipt must carry}"
  SILENCE="${6:?how long a silent heartbeat is a loss}"
  GRACE="${7:-60s}"
  LOST_AFTER="${8:-}"
  IN="$OP/in"
  ARMING="$(cat "$IN/standby/sentinel-arming")"
  PMEAS="$(j "$IN/standby/sentinel-identity.json" 'd["measurement_hex"]')"
  DEST="$(j "$IN/standby-c/destination.json" 'd["endpoint"]')"
  DMEAS="$(j "$IN/standby-c/destination.json" 'd["measurement_hex"]')"
  args=(failover issue --key "$OP/operator.seed" --kid operator-1 --serial 2
    --sentinel-pub "$IN/standby/sentinel.pem" --sentinel-arming "$ARMING" --primary-kind "$KIND" --primary-measurement "$PMEAS"
    --standby-kind "$KIND" --standby-endpoint "$DEST" --standby-measurement "$DMEAS"
    --heartbeat-timeout "$SILENCE" --stopped-grace "$GRACE" --require-gate "$GATE"
    --threshold 2 --retain-generations 2 --no-compromise-trigger
    --reason "authority-quorum drill, the next policy: the standby that went on is the primary, a new standby, and the set in force; then it and one custodian are lost at once")
  if [ "$KIND" = simulated ]; then
    j "$IN/standby/sentinel-identity.json" 'd["attestor_public_key_pem"]' > "$OP/next-primary-attestor.pem"
    args+=(--primary-attestor-pub "$OP/next-primary-attestor.pem")
  fi
  : > "$OP/word-cas-2.pem"
  MACHINES=()
  while read -r PLACE D; do
    [ -n "$D" ] || continue
    # In the order of its places from 1, with none left out: the policy
    # gives a custodian its index by where it stands in the list.
    [ "$PLACE" = "$(( ${#MACHINES[@]} + 1 ))" ] || { echo "operator.sh next: the set in force names place $PLACE where place $(( ${#MACHINES[@]} + 1 )) comes" >&2; exit 2; }
    args+=(--custodian "identity=$IN/$D/identity.json,endpoint=$(cat "$IN/$D/endpoint"),place=$(cat "$IN/$D/place")")
    [ ! -s "$IN/$D/word.crt" ] || cat "$IN/$D/word.crt" >> "$OP/word-cas-2.pem"
    MACHINES+=("$IN/$D")
  done < <(sort -n "$IN/next/set.txt")
  [ "${#MACHINES[@]}" = 3 ] || { echo "operator.sh next: the set in force names ${#MACHINES[@]} machines, not three" >&2; exit 2; }
  [ -s "$OP/word-cas-2.pem" ] || rm -f "$OP/word-cas-2.pem"
  [ -z "$LOST_AFTER" ] || args+=(--lost-after "$LOST_AFTER")
  anchors_file "$OP/anchors-2.json" "$IN/standby-c/destination.json" "${MACHINES[@]}"
  "$ACPCTL" "${args[@]}" --out "$OP/failover-2.json" > "$OP/failover-2-issue.txt"
  "$ACPCTL" failover verify --in "$OP/failover-2.json" --pubkey "$OP/operator.pem" --kid operator-1 > "$OP/failover-2-verify.txt"
  ;;
*) echo "operator.sh: keys, policy or next; got $CMD" >&2; exit 2 ;;
esac
