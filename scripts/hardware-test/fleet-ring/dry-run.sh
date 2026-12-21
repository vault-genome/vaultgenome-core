#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit's dry run: the ring's machines as process groups of one
# workstation — five servers of the fleet (acp-bootstrap, the ring's hand in
# it), three custodians (sagvd failover) —, each in a directory of its own,
# with a simulated TEE and a tree of files where the model would be. No
# hardware and no cloud. The policy is the one a run on machines signs: the
# rule the stage's page names, by default; words answered over TLS under
# each custodian's own CA; each sentinel armed on the record.
#
# It holds the record it leaves to check.sh, as run.sh does. What it cannot
# show is what only machines show: reports of real chips, keys sealed to
# hardware, the model, the network between clouds, the timings.
#
#   dry-run.sh ring    the acceptance: the primary destroyed, and the ring
#                      moves; three times, each time from the primary the
#                      move before made, no one acting between. Before each
#                      move one candidate's copy can take nothing more (the
#                      best by the board): every custodian leaves it out,
#                      and its decision says why. In the middle of the third
#                      the operator stops everything: every custodian closes
#                      its decision, and nothing moves; at the lift the move
#                      is done.
#   dry-run.sh stale   the first server of the list after the primary is
#                      behind: its copy takes nothing more, until it is behind
#                      by more than the rule's lag; every custodian leaves it
#                      out, and the move goes to another server
#   dry-run.sh split   the shares of a move split between two servers, and
#                      come together on one: one share on server 3, one on
#                      server 2; server 3 gives its share up at custodian 1's
#                      asking, and the key comes together on server 2
#   dry-run.sh stranger  another chip given server 2's configuration does not
#                      start as it; server 3's machine answers at server 2's
#                      address, and no custodian takes what it says there
#   dry-run.sh stop    the operator's stop before an alarm: the model stands;
#                      the primary is destroyed under it, and nothing moves
#   dry-run.sh cut     the primary cut off from its custodians: its sentinel
#                      halts by itself before any of them decides
#   dry-run.sh lift    the operator's stop and its lift: the primary goes on
#                      in the same turn, and nothing has moved
#   dry-run.sh replace a custodian lost between moves: the machine of the
#                      reserve replaces it, and the next move takes its key
#                      from the new set's shares
set -euo pipefail
MODE="${1:-ring}"
case "$MODE" in
  ring|stale|split|stranger|stop|cut|lift|replace) ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;;
esac
KIT="$(cd "$(dirname "$0")" && pwd)"
ROOT="${VG_ROOT:-$(cd "$KIT/../../.." && pwd)}"
W="$(mktemp -d)"
BIN="$W/bin"; OP="$W/operator"; EVIDENCE="$W/evidence"
mkdir -p "$BIN" "$OP" "$EVIDENCE" "$W/pids"
export W KIT BIN OP EVIDENCE MODE
# shellcheck source=lib.sh
. "$KIT/lib.sh"
RESULT=FAIL
# What a mode needs of the run: a server provisioned and never started
# (stranger), the kit's relays in front of server 1 and of each custodian
# (cut), the machine of the reserve under a policy that names it (replace).
IDLE=""; RELAYS=no; RESERVE=no
case "$MODE" in
  stranger) IDLE=2 ;;
  cut) RELAYS=yes ;;
  replace) RESERVE=yes; export LOST_AFTER=60s ;;
esac
# holders: the machines that hold shares, or may — the custodians, and the
# machine of the reserve.
holders() { echo custodian-1 custodian-2 custodian-3; [ "$RESERVE" = no ] || echo reserve-1; }

# --- the run's end: nothing of it runs after it -------------------------------------------------------------------
#
# Every machine of the run leads process groups of its own (lib.sh, start),
# and what it started names its directory. A run that leaves a process
# behind has not passed, whatever its record says.
running() {
  { for f in "$W"/pids/*.pid; do [ -f "$f" ] && pgrep -g "$(cat "$f")"; done; pgrep -f "$W/"; } 2>/dev/null | sort -u | while read -r p; do
    case "$(ps -o stat= -p "$p" 2>/dev/null)" in ""|Z*) ;; *) echo "$p" ;; esac
  done
  return 0
}
stop_all() {
  local f n=0
  for f in "$W"/pids/*.pid; do [ -f "$f" ] && { kill -CONT -- "-$(cat "$f")"; kill -TERM -- "-$(cat "$f")"; } 2>/dev/null; done
  pkill -CONT -f "$W/" 2>/dev/null || true
  pkill -TERM -f "$W/" 2>/dev/null || true
  until [ -z "$(running)" ] || [ "$n" -ge 25 ]; do sleep 0.2; n=$((n + 1)); done
  for f in "$W"/pids/*.pid; do [ -f "$f" ] && kill -KILL -- "-$(cat "$f")" 2>/dev/null; done
  pkill -KILL -f "$W/" 2>/dev/null || true
  n=0
  until [ -z "$(running)" ] || [ "$n" -ge 25 ]; do sleep 0.2; n=$((n + 1)); done
  [ -z "$(running)" ]
}
cleanup() {
  set +e
  [ -z "${GUARD:-}" ] || kill -KILL -- "-$GUARD" 2>/dev/null
  if ! stop_all; then
    log "processes of the run are running still, after its machines were stopped:"
    for p in $(running); do ps -o pid=,pgid=,command= -p "$p" 2>/dev/null | cut -c1-160; done
    RESULT=FAIL
  fi
  # A copy a mode made take nothing more takes again: the run's directory
  # is its runner's to remove.
  chmod -R u+w "$W" 2>/dev/null
  if [ "$RESULT" = PASS ] && [ -z "${VG_KEEP:-}" ]; then rm -rf "$W"; else echo "left for a look: $W"; fi
}
trap cleanup EXIT
# A run that is killed outright cleans up nothing: the guard waits for this
# process to be gone, and stops what of the run runs then.
# shellcheck disable=SC2016  # the guard's words are its own to read
env "W=$W" python3 -c "$LEADS" bash -c '
while kill -0 "$1" 2>/dev/null; do sleep 1; done
for f in "$W"/pids/*.pid; do [ -f "$f" ] && kill -KILL -- "-$(cat "$f")" 2>/dev/null; done
pkill -KILL -f "$W/"' guard "$$" < /dev/null > /dev/null 2>&1 &
GUARD=$!
disown "$GUARD"

# --- 1. the programs ------------------------------------------------------------------------------------------------
step "1. the programs, built from $(git -C "$ROOT" rev-parse --short HEAD)"
echo "$MODE" > "$EVIDENCE/mode.txt"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
# What the run is made of — the code and this kit, its records aside — and
# what of it differs from that commit.
git -C "$ROOT" status --porcelain -- cmd internal go.mod go.sum scripts/hardware-test/fleet-ring \
  ':(exclude)scripts/hardware-test/fleet-ring/evidence' > "$EVIDENCE/code-dirty.txt"
# Go stamps a binary as modified when `git status` prints anything; files
# the build does not read are left out of that one question.
( cd "$ROOT" && export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no
  for p in acp-bootstrap sagvd acpctl; do go build -trimpath -o "$BIN/$p" "./cmd/$p"; done
  go build -trimpath -o "$BIN/keygen" ./cmd/acp-keygen )
(cd "$BIN" && shasum -a 256 acp-bootstrap sagvd acpctl keygen) > "$EVIDENCE/binaries.sha256"
(cd "$KIT" && shasum -a 256 -- *.sh *.py) > "$EVIDENCE/kit.sha256"

# --- 2. the machines ------------------------------------------------------------------------------------------------
step "2. the machines: five servers of the fleet and three custodians, each a directory and its process groups"
# ports <n>: n ports of the loopback no process holds now, all different.
ports() { python3 -c 'import socket,sys
s=[socket.socket() for _ in range(int(sys.argv[1]))]
[x.bind(("127.0.0.1",0)) for x in s]
print(" ".join(str(x.getsockname()[1]) for x in s))' "$1"; }
machine() { # machine <name> VAR=value...
  local m="$1"; shift
  mkdir -p "$W/$m"
  { echo "VG_BIN=$BIN"; echo VG_TEE=simulated; echo VG_ADDR=127.0.0.1; for kv in "$@"; do echo "${kv%%=*}='${kv#*=}'"; done; } > "$W/$m/env"
}
for i in $SERVERS; do machine "server-$i" "VG_INDEX=$i" "VG_PORTS=$(ports 2)"; done
for m in $(holders); do machine "$m" "VG_KID=$m" "VG_PORTS=$(ports 4)" "VG_RESERVE=$RESERVE"; done
if [ "$RELAYS" = yes ]; then for m in relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do machine "$m" "VG_PORTS=$(ports 1)"; done; fi
{ for i in $SERVERS; do echo "server-$i $(place_of "server-$i")"; done
  for m in $(holders); do echo "$m $(place_of "$m")"; done; } > "$EVIDENCE/machines.txt"

# --- 3. the operator's keys, and each machine's own ---------------------------------------------------------------
step "3. the operator's keys; each server's sentinel key, arming and identity"
OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" keys
for i in $SERVERS; do
  m="server-$i"
  cp -R "$OP/tree" "$W/$m/tree"
  put "$m" "$OP/transport/api_token" api_token
  put "$m" "$OP/operator.pem" operator.pem
  on "$m" server.sh provision
  get "$m" identity.json "$OP/identity-$m.json"
done
for i in $SERVERS; do cat "$(at "server-$i" server.crt)"; done > "$OP/fleet-cas.pem"
for i in $SERVERS; do put "server-$i" "$OP/fleet-cas.pem" fleet-cas.pem; done
# anchors servers|all: the ring's anchors, by what its servers — or all its
# machines — printed of themselves (anchors.py), in OP/anchors.json.
anchors() {
  local m dirs=()
  for m in $(for i in $SERVERS; do echo "server-$i"; done) $([ "$1" = servers ] || holders); do
    mkdir -p "$OP/machines/$m" && cp "$OP/identity-$m.json" "$OP/machines/$m/identity.json"
    dirs+=("$OP/machines/$m")
  done
  python3 "$KIT/anchors.py" "$OP/anchors.json" "${dirs[@]}"
}
anchors servers
step "   each custodian's keys and identity, its registry anchored at the server the ring starts on"
for m in $(holders); do
  put "$m" "$OP/anchors.json" anchors.json
  put "$m" "$OP/fleet-cas.pem" fleet-cas.pem
  put "$m" "$OP/operator.pem" operator.pem
  put "$m" "$OP/stop.json" stop.json
  for f in client.crt client.key api_token; do put "$m" "$OP/transport/$f" "transport/$f"; done
  on "$m" custodian.sh provision
  get "$m" identity.json "$OP/identity-$m.json"
done

# --- 4. the policy --------------------------------------------------------------------------------------------------
step "4. the operator's policy: the fleet of five, the three custodians, the rule by default"
: > "$OP/fleet.txt"; : > "$OP/custodians.txt"; : > "$OP/reserve.txt"
# listed <machine>: where the policy names it — where it answers, or the
# kit's relay in front of it (cut), which leads there.
listed() {
  local at; at="$(cat "$(at "$1" endpoint.txt)")"
  if [ "$RELAYS" = yes ] && [ -d "$W/relay-$1" ]; then
    echo "${at#https://}" > "$W/relay-$1/target"
    echo "https://127.0.0.1:$(grep VG_PORTS "$W/relay-$1/env" | cut -d"'" -f2)"
  else
    echo "$at"
  fi
}
for i in $SERVERS; do
  m="server-$i"
  echo "identity=$OP/identity-$m.json,endpoint=$(listed "$m"),place=$(place_of "$m"),label=server $i,arming=$(cat "$(at "$m" arming.txt)")" >> "$OP/fleet.txt"
done
for m in custodian-1 custodian-2 custodian-3; do
  echo "identity=$OP/identity-$m.json,endpoint=$(listed "$m"),place=$(place_of "$m")" >> "$OP/custodians.txt"
done
[ "$RESERVE" = no ] || echo "identity=$OP/identity-reserve-1.json,endpoint=$(listed reserve-1),place=$(place_of reserve-1)" >> "$OP/reserve.txt"
OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" policy "the fleet-ring kit's dry run: $MODE"
# The ring's anchors, by every machine of it, and each machine's registry
# built from them.
anchors all
for i in $SERVERS; do put "server-$i" "$OP/anchors.json" anchors.json; on "server-$i" server.sh registry; done
for m in $(holders); do put "$m" "$OP/anchors.json" anchors.json; on "$m" custodian.sh registry; done
for m in $(holders); do cat "$(at "$m" word-ca.pem)"; done > "$OP/word-cas.pem"
for m in $(for i in $SERVERS; do echo "server-$i"; done) $(holders); do
  put "$m" "$OP/policy.json" policy.json
  put "$m" "$OP/word-cas.pem" word-cas.pem
done

# --- 5. the ring starts ---------------------------------------------------------------------------------------------
step "5. the servers start, and the custodians; the ring starts on server 1"
ready() { local h; read -r _ h <<< "$(grep VG_PORTS "$W/$1/env" | cut -d"'" -f2)"; curl -sf "http://127.0.0.1:$h/readyz" > /dev/null; }
if [ "$RELAYS" = yes ]; then
  for m in relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do
    start "$m" relay python3 "$KIT/relay.py" --listen "127.0.0.1:$(grep VG_PORTS "$W/$m/env" | cut -d"'" -f2)" \
      --target "$W/$m/target" --cut "$W/$m/cut" --log "$W/$m/live/relay.jsonl"
  done
fi
for i in $SERVERS; do
  case " $IDLE " in *" $i "*) note "server $i is provisioned and named by the policy, and not started"; continue ;; esac
  start "server-$i" acp-bootstrap "$BIN/acp-bootstrap" -config "$(at "server-$i" config.json)"
  wait_for 60 "server $i to say it is ready" ready "server-$i"
done
for m in $(holders); do
  start "$m" sagvd "$BIN/sagvd" failover -config "$(at "$m" sagvd.json)" -policy "$(at "$m" policy.json)" -poll 1s -report "$(at "$m" report.json)"
done
wait_for 180 "every custodian to hold its share of a generation server 1 sealed in turn 0" held_by_all 1 0

# --- 6. the mode ----------------------------------------------------------------------------------------------------
# whole_at <server> <of server> <turn>: the server holds a generation the
# primary of that turn sealed whole, in its copy.
whole_at() { ls "$(copy_of "$1" "$2" "$3")"/gen-*.genome > /dev/null 2>&1; }
# decided <custodian> <turn>: the custodian decided the move of that turn.
decided() { said "custodian-$1" sagvd "failover decided" "turn=$2"; }
# closed_under <custodian> <turn> <serial>: it closed its decision of the
# turn under the operator's stop of that serial.
closed_under() {
  said "custodian-$1" sagvd "the operator's stop came in the middle of the move: the decision is closed as not completed, and the turn is still to be moved" \
    "turn=$2" "stop_serial=$3"
}
# behind <candidate> <primary> <turn>: every custodian holds its share of a
# generation the primary sealed more than the rule's lag (M, 120 s) — and
# ten seconds more — after the newest the candidate holds whole, as the
# primary's heartbeat says. A custodian's board holds a server to the rule
# by the newest record the custodian holds itself.
behind() {
  local held
  held="$(newest_sealed "$(copy_of "$1" "$2" "$3")")"
  [ -n "$held" ] && python3 - "$(outbox "$2" "$3")" "$held" <<'PY'
import calendar, json, sys, time
outbox, held = sys.argv[1], int(sys.argv[2])
try:
    holders = json.load(open(outbox + "/heartbeat.json"))["custody"]["holders"]
    if len(holders) != 3 or any(h.get("held") is None for h in holders):
        sys.exit(1)
    for h in holders:
        at = json.load(open("%s/gen-%06d.seal.json" % (outbox, h["held"])))["sealed_at"]
        if calendar.timegm(time.strptime(at[:19], "%Y-%m-%dT%H:%M:%S")) - held <= 130:
            sys.exit(1)
except (OSError, ValueError, KeyError, TypeError):
    sys.exit(1)
PY
}
# stop_list <serial> <reason> [-all]: the operator signs it, and every
# custodian is given it, whole.
stop_list() {
  OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" stop "$@"
  for m in $(holders); do put "$m" "$OP/stop.json" stop.json; done
  note "the operator's stop list of serial $1 given to every custodian: $2"
}
live_servers() {
  for i in $SERVERS; do
    case " $IDLE " in *" $i "*) continue ;; esac
    [ -e "$W/server-$i/destroyed" ] || echo "$i"
  done
}

mode_ring() {
  local turn from=1 to candidate i
  for turn in 0 1 2; do
    step "6.$((turn + 1)) the move of turn $turn, from server $from"
    for i in $(live_servers); do
      [ "$i" = "$from" ] || wait_for 120 "server $i to hold a generation of turn $turn whole" whole_at "$i" "$from" "$turn"
    done
    # The best by the board: the first candidate of the list can keep
    # nothing more of the primary's chain, until it is behind by more than
    # the rule lets a copy be.
    candidate="$(live_servers | grep -vx "$from" | head -1)"
    on "server-$candidate" server.sh stop-copies "$(sentinel_of "$from")-p1-t$turn"
    echo "$turn $candidate" >> "$EVIDENCE/degraded.txt"
    note "server $candidate's copy of the chain of turn $turn takes nothing more"
    wait_for 300 "every custodian to hold its share of a generation sealed more than the lag after the newest server $candidate holds whole" behind "$candidate" "$from" "$turn"
    if [ "$turn" = 2 ]; then
      for i in $(live_servers); do on "server-$i" server.sh hold-gate; done
      note "every server's gate holds a restore at it"
    fi
    destroy "server-$from"
    if [ "$turn" = 2 ]; then
      for i in $CUSTODIANS; do wait_for 120 "custodian $i to decide the move of turn 2" decided "$i" 2; done
      stop_list 2 "the operator's stop in the middle of the third move" -all
      for i in $CUSTODIANS; do wait_for 120 "custodian $i to close its decision of turn 2 under the stop of serial 2" closed_under "$i" 2 2; done
      for i in $(live_servers); do on "server-$i" server.sh let-gate-go; done
      note "every server's gate is let go: what stood at it goes through, under the stop"
      i=0
      while [ "$i" -lt 20 ]; do
        if moved_by_all 2 "$from" > /dev/null; then note "FAILED: the move of turn 2 was recorded under the operator's stop"; return 1; fi
        sleep 1; i=$((i + 1))
      done
      note "for 20 s under the stop no custodian recorded the move of turn 2"
      stop_list 3 "the lift of the operator's stop"
      # A server that restored under the stop is not confirmed, and holds the
      # key until the decision the stop closed ends its life — 15 min by
      # default —, then destroys it; after the lift the trigger is decided
      # anew, and no share is released while that server may hold one
      # (ADR 0045, decision 7; ADR 0044, decision 5).
      note "the move of turn 2 is decided anew once the decisions the stop closed have run out their life (15 min by default)"
      wait_for 1260 "every custodian to record the move of turn 2, decided anew after the lift" moved_by_all 2 "$from"
    fi
    wait_for 300 "every custodian to record the move of turn $turn" moved_by_all "$turn" "$from"
    to="$(moved_by_all "$turn" "$from")"
    echo "$turn $from $to" >> "$EVIDENCE/moves.txt"
    note "the move of turn $turn: from server $from to server $to"
    [ "$to" != "$candidate" ] || { note "FAILED: the move went to server $candidate, whose copy was behind"; return 1; }
    on "server-$candidate" server.sh mend-copies "$(sentinel_of "$from")-p1-t$turn"
    wait_for 180 "every custodian to hold its share of a generation server $to sealed in turn $((turn + 1))" held_by_all "$to" $((turn + 1))
    from="$to"
  done
}
mode_stale() {
  local from=1 candidate=2 to
  step "6. the first server of the list after the primary falls behind: server $candidate"
  for i in $(live_servers); do [ "$i" = "$from" ] || wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" "$from" 0; done
  on "server-$candidate" server.sh stop-copies "$(sentinel_of "$from")-p1-t0"
  echo "0 $candidate" >> "$EVIDENCE/degraded.txt"
  wait_for 300 "every custodian to hold its share of a generation sealed more than the lag after the newest server $candidate holds whole" behind "$candidate" "$from" 0
  destroy "server-$from"
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 "$from"
  to="$(moved_by_all 0 "$from")"
  echo "0 $from $to" >> "$EVIDENCE/moves.txt"
  on "server-$candidate" server.sh mend-copies "$(sentinel_of "$from")-p1-t0"
}

released() { said "custodian-$1" sagvd "this custodian's share released to the standby" "turn=$2"; }
under_way() { said "custodian-$1" sagvd "the move of the turn is under way: this custodian gives the server it went to its word for the turn after, and waits for it to go on" "turn=$2" "server=$3"; }
decided_anew() { said "custodian-$1" sagvd "the failover is decided anew within its turn: the turn comes together on another server" "from_server=$2" "to_server=$3"; }

mode_split() {
  local to
  step "6. the shares of a move split between servers 3 and 2, and come together on server 2"
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  hold custodian-2; hold custodian-3; hold server-2; hold server-4; hold server-5
  destroy server-1
  wait_for 120 "custodian 1 to release its share of turn 0" released 1 0
  hold server-3
  let_go server-2; let_go custodian-2
  wait_for 120 "custodian 2 to release its share of turn 0" released 2 0
  let_go server-3; let_go server-4; let_go server-5
  wait_for 120 "custodian 1 to take its decision anew to server 2, server 3 having given its share up" decided_anew 1 3 2
  for i in 1 2; do wait_for 120 "custodian $i to see the move of turn 0 under way on server 2" under_way "$i" 0 2; done
  let_go custodian-3
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
}

# --- stranger --------------------------------------------------------------------------------------------------------
# Server 2 is provisioned, named by the policy, and never started (IDLE=2).
# reconfigured <from machine> <to machine> <python statements over c>: the
# configuration of a machine, edited, as another machine's.
reconfigured() {
  python3 - "$W/$1/config.json" "$W/$2/config.json" "$3" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
exec(sys.argv[3], {"c": c})
json.dump(c, open(sys.argv[2], "w"), indent=2)
PY
}
foreign_refused() { ! kill -0 "$(cat "$W/pids/foreign-2@acp-bootstrap.pid")" 2>/dev/null && grep -q "this machine is not fleet server 2 as policy serial 1 pins it" "$W/foreign-2/live/acp-bootstrap.log"; }
took_no_statement_of_2() { local m; for m in $SET; do said "$m" sagvd "a fleet server gave this custodian no statement it takes" server=2 || return 1; done; }
mode_stranger() {
  local to two health
  step "6. a stranger at an address of the list: another chip refuses to be server 2; server 3's machine answers at server 2's address"
  # Another chip given server 2's configuration — its sentinel's key too —:
  # a seed of its own, and the rest as server 2 has it.
  machine foreign-2
  head -c 32 /dev/urandom > "$W/foreign-2/tee.seed" && chmod 600 "$W/foreign-2/tee.seed"
  reconfigured server-2 foreign-2 "c['tee']['seed_path'] = '$W/foreign-2/tee.seed'"
  # It is to end by itself.
  touch "$W/foreign-2/stopped"
  start foreign-2 acp-bootstrap "$BIN/acp-bootstrap" -config "$W/foreign-2/config.json"
  wait_for 60 "an acp-bootstrap on another chip, given server 2's configuration, to refuse to start as it" foreign_refused
  # Server 3's machine — its chip, its sentinel's key — listening where the
  # policy names server 2.
  read -r two _ <<< "$(grep VG_PORTS "$W/server-2/env" | cut -d"'" -f2)"
  read -r health <<< "$(ports 1)"
  machine stranger "VG_PORTS=$two $health"
  mkdir -p "$W/stranger/restored" "$W/stranger/chains" "$W/stranger/model"
  reconfigured server-3 stranger "c['http']['listen_address'] = '127.0.0.1:$two'; c['health']['listen_address'] = '127.0.0.1:$health'; c['genome']['restore_dir'] = '$W/stranger/restored'; c['genome']['ring']['chains_dir'] = '$W/stranger/chains'; c['genome']['ring']['model_dir'] = '$W/stranger/model'"
  start stranger acp-bootstrap "$BIN/acp-bootstrap" -config "$W/stranger/config.json"
  wait_for 60 "server 3's machine to answer at server 2's address" ready stranger
  for i in 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  destroy server-1
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  [ "$to" != 2 ] || { note "FAILED: the move went to server 2's address, where server 3's machine answers"; return 1; }
  took_no_statement_of_2 || { note "FAILED: a custodian did not say that it took no statement of server 2"; return 1; }
  note "every custodian took no statement of server 2: what answers at its address is server 3's machine"
}

# --- stop and lift ---------------------------------------------------------------------------------------------------
the_model_stopped() { said server-1 acp-bootstrap "the model stops: each process is asked, and killed after the grace"; }
the_model_again() { said server-1 acp-bootstrap "the model starts again: the sentinel goes on, and holds the custodians' words"; }
nobody_decided() { local m; for m in $SET; do ! said "$m" sagvd "failover decided" || return 1; done; }
mode_stop() {
  step "6. the operator's stop before an alarm: the model stands; the primary destroyed under it, and nothing moves"
  stop_list 2 "the operator's stop before an alarm" -all
  wait_for 60 "server 1's sentinel to halt under the operator's stop" halted 1 0 operator
  wait_for 60 "server 1's hand to stop the model" the_model_stopped
  destroy server-1
  stands 0 60
  nobody_decided || { note "FAILED: a custodian decided a move under the operator's stop"; return 1; }
  note "under the operator's stop, with the primary destroyed, no custodian decided anything for 60 s"
}
mode_lift() {
  step "6. the operator's stop, and its lift: the primary goes on in the same turn, and nothing has moved"
  stop_list 2 "the operator's stop" -all
  wait_for 60 "server 1's sentinel to halt under the operator's stop" halted 1 0 operator
  wait_for 60 "server 1's hand to stop the model" the_model_stopped
  stop_list 3 "the lift of the operator's stop"
  wait_for 60 "server 1's sentinel to go on in turn 0" going_on 1 0
  wait_for 60 "server 1's hand to start the model again" the_model_again
  nobody_decided || { note "FAILED: a custodian decided a move under no alarm"; return 1; }
  note "at the lift server 1 went on in turn 0, and no custodian decided anything"
}
# stands <turn> <seconds>: for that long no custodian records the move of the turn.
stands() {
  local n=0 m
  while [ "$n" -lt "$2" ]; do
    for m in $SET; do
      if move_of "$m" "$1" > /dev/null 2>&1; then note "FAILED: $m recorded the move of turn $1"; return 1; fi
    done
    sleep 1; n=$((n + 1))
  done
}

# --- cut -------------------------------------------------------------------------------------------------------------
# The policy names server 1 and each custodian at a relay of the kit's (relays: yes); the mode cuts them.
mode_cut() {
  local to
  step "6. the primary cut off from its custodians: it stops by itself before any of them decides"
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  for r in relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do touch "$W/$r/cut"; done
  note "the relays in front of server 1 and of every custodian are cut"
  wait_for 120 "server 1's sentinel to halt, its custodians not heard" halted 1 0 not_heard
  heartbeat 1 0 'd["at"]' > "$EVIDENCE/cut-halted-at.txt"
  for m in $SET; do wait_for 120 "$m to decide the move of turn 0" said "$m" sagvd "failover decided" turn=0; done
  for r in relay-custodian-1 relay-custodian-2 relay-custodian-3; do rm -f "$W/$r/cut"; done
  note "the relays in front of the custodians carry again; server 1's stays cut"
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
}

# --- replace ---------------------------------------------------------------------------------------------------------
# The policy names the machine of the reserve and holds a custodian lost after LOST_AFTER without an answer.
words_in_force() {
  python3 - "$OP/word-cas.pem" "$@" <<'PY'
import json, ssl, sys, urllib.request
ca, machines = sys.argv[1], sys.argv[2:]
ctx = ssl.create_default_context(cafile=ca)
seen = set()
for place, m in enumerate(machines, 1):
    url = open(m + "/endpoint.txt").read().strip() + "/v1/custody/word"
    try:
        w = json.load(urllib.request.urlopen(url, context=ctx, timeout=5))
    except Exception:
        sys.exit(1)
    if w.get("index") != place or not w.get("in_force"):
        sys.exit(1)
    seen.add(w["in_force"])
sys.exit(0 if len(seen) == 1 else 1)
PY
}
dealt_to_the_set() {
  [ "$(heartbeat 1 0 'd.get("custody") and d["custody"].get("in_force") and len(d["custody"]["holders"]) == 3 and d["custody"]["holders"][2]["custodian"] == "reserve-1" and all(h.get("held") is not None for h in d["custody"]["holders"])' 2>/dev/null)" = True ]
}
mode_replace() {
  local to
  step "6. custodian 3 lost between moves: the machine of the reserve replaces it, and the next move takes its key from the new set's shares"
  stop_machine custodian-3
  note "custodian 3 is lost: its sagvd ended"
  SET="custodian-1 custodian-2 reserve-1"
  wait_for 300 "the replacement to stand for custodians 1 and 2 and the machine of the reserve in place 3" words_in_force "$W/custodian-1" "$W/custodian-2" "$W/reserve-1"
  wait_for 180 "server 1's sentinel to deal to the set the replacement left, each of it holding its share" dealt_to_the_set
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  destroy server-1
  wait_for 300 "every machine of the set to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  said reserve-1 sagvd "this custodian's share released to the standby" turn=0 || { note "FAILED: the machine of the reserve released no share of the move"; return 1; }
  note "the machine of the reserve, in place 3, released its share of the move of turn 0"
}

"mode_$MODE"

# --- 7. the record --------------------------------------------------------------------------------------------------
step "7. the record: the operator's, each machine's public records and logs; the custodians' logs once they are stopped"
mkdir -p "$EVIDENCE/operator"
cp "$OP"/policy.json "$OP"/policy-issue.txt "$OP"/policy-verify.txt "$OP"/fleet.txt "$OP"/custodians.txt "$OP"/identity-*.json "$OP"/stop*.json \
  "$OP/word-cas.pem" "$OP/fleet-cas.pem" "$OP/anchors.json" "$EVIDENCE/operator/"
# A custodian's report says what it did last, and a custodian that is
# stopped reports that it stopped: each report is taken while it runs.
for m in $(holders); do
  mkdir -p "$EVIDENCE/$m"
  [ ! -f "$W/$m/report.json" ] || cp "$W/$m/report.json" "$EVIDENCE/$m/report.json"
done
for m in $(holders); do stop_machine "$m"; done
echo "$SET" > "$EVIDENCE/set.txt"
for m in $(holders); do
  d="$EVIDENCE/$m"
  cp "$W/$m"/{identity.json,sagvd.json} "$W/$m/live/sagvd.log" "$d/"
  "$BIN/acpctl" audit query --audit "$W/$m/xcc-audit.db" --limit 0 --json > "$d/audit-events.jsonl"
  json "$W/$m/identity.json" 'd["audit_public_key_pem"]' > "$W/$m/audit.pem"
  "$BIN/acpctl" audit verify --audit "$W/$m/xcc-audit.db" --audit-pubkey "$W/$m/audit.pem" --audit-kid "$m-audit" --json > "$d/audit-verify.json"
done
for m in stranger foreign-2 relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do
  [ -d "$W/$m/live" ] || continue
  mkdir -p "$EVIDENCE/$m" && cp "$W/$m"/live/* "$EVIDENCE/$m/"
done
for i in $SERVERS; do
  m="server-$i" d="$EVIDENCE/server-$i"
  mkdir -p "$d"
  cp "$W/$m"/{identity.json,armed.json,config.json} "$d/"
  [ ! -f "$W/$m/live/acp-bootstrap.log" ] || cp "$W/$m/live/acp-bootstrap.log" "$d/"
  # Of each chain it keeps, the records — heartbeats, seal records, the
  # arming —, and no bundle: what the model is made of stays on the machine.
  python3 - "$W/$m/chains" "$d/chains" <<'PY'
import os, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
for root, _, files in os.walk(src):
    for f in files:
        if f in ("heartbeat.json", "arming.json") or (f.startswith("gen-") and f.endswith(".seal.json")):
            to = os.path.join(dst, os.path.relpath(root, src))
            os.makedirs(to, exist_ok=True)
            shutil.copy2(os.path.join(root, f), to)
PY
done
python3 "$ROOT/scripts/hardware-test/redact-record.py" "$EVIDENCE"
(cd "$EVIDENCE" && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt)
if bash "$KIT/check.sh" "$EVIDENCE"; then RESULT=PASS; fi
stop_all || RESULT=FAIL
echo "DRY RUN ($MODE): $RESULT"
[ "$RESULT" = PASS ]
