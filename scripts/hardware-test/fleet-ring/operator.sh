#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The operator of the ring, on the runner's machine, in OP: the keys it
# signs with, the deployment's transport, the policy, and its console, where
# it watches the fleet, stops everything and lifts the stop (screen.py). BIN
# is where the programs are.
#
#   operator.sh keys
#       its stop key (operator-1) and a first list that stops nothing; its
#       console's directory, with that key in it; the deployment's tree
#       (keygen): the CA a server of the fleet holds the machines that ask it
#       to, a client's certificate of it, and the transport's token
#   operator.sh policy <reason>
#       the fleet's servers, the custodians and the reserve as the runner
#       wrote them, one identity=…,endpoint=…,place=… a line, in
#       OP/fleet.txt, OP/custodians.txt and OP/reserve.txt: signs the
#       policy of serial 1 under the rule the stage's page names — the
#       product's defaults, but the memory a server must have free when the
#       run takes a candidate's (FLEET_MIN_MEMORY) —, and has `failover
#       verify` say it stands
#   operator.sh pass
#       the pass of the fleet, which the operator opens at its console: where
#       each machine that keeps the fleet's keys answers a person, as the
#       runner wrote them, one <signing key ID>=<host>:<port> a line, in
#       OP/consoles.txt
set -euo pipefail
: "${OP:?operator.sh: OP}" "${BIN:?operator.sh: BIN}"
cd "$OP"
cmd="${1:?operator.sh: keys, policy or pass}"

case "$cmd" in
  keys)
    "$BIN/acpctl" stop keygen -out operator.seed -pub operator.pem
    "$BIN/acpctl" stop issue -key operator.seed -kid operator-1 -serial 1 -reason "the ring's first list: nothing stops" -out stop-1.json
    mkdir -m 700 console
    cp operator.seed console/identity.seed && chmod 600 console/identity.seed
    "$BIN/keygen" -out "$OP/tree" -quiet
    mkdir -p transport
    cp tree/acp-compute/tls/client.crt transport/client.crt
    cp tree/acp-compute/tls/client.key transport/client.key
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > transport/api_token
    chmod 600 transport/client.key transport/api_token
    ;;
  policy)
    reason="${2:?the reason the policy is signed for}"
    args=(failover issue --key operator.seed --kid operator-1 --serial 1 --heartbeat-timeout 30s --require-gate EQUIVALENT
      --reason "$reason" --threshold 2 --out policy.json)
    while IFS= read -r line; do args+=(--fleet-server "$line"); done < fleet.txt
    while IFS= read -r line; do args+=(--custodian "$line"); done < custodians.txt
    if [ -s reserve.txt ]; then
      while IFS= read -r line; do args+=(--reserve "$line"); done < reserve.txt
      args+=(--lost-after "${LOST_AFTER:?the time a custodian is held lost after}")
    fi
    [ -z "${FLEET_LAG:-}" ] || args+=(--fleet-lag "$FLEET_LAG")
    [ -z "${FLEET_MIN_MEMORY:-}" ] || args+=(--fleet-min-memory-bytes "$FLEET_MIN_MEMORY")
    "$BIN/acpctl" "${args[@]}" > policy-issue.txt
    "$BIN/acpctl" failover verify --in policy.json --pubkey operator.pem --kid operator-1 > policy-verify.txt
    grep -q stands policy-verify.txt
    ;;
  pass)
    args=(console fleet-pass --policy policy.json --pubkey operator.pem --kid operator-1 --out fleet.vgpass)
    while IFS= read -r line; do args+=(--at "$line"); done < consoles.txt
    "$BIN/acpctl" "${args[@]}"
    ;;
  *) echo "operator.sh: no command $cmd" >&2; exit 2 ;;
esac
