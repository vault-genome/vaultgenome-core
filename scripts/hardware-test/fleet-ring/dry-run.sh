#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit's dry run: the ring's machines as process groups of one
# workstation — five servers of the fleet (acp-bootstrap, the ring's hand in
# it), three custodians (sagvd failover) —, each in a directory of its own,
# with a simulated TEE and a tree of files where the model would be; and the
# operator at their console (vgconsole), which asks the custodians. No
# hardware and no cloud. The policy is the one a run on machines signs: the
# product's default rule; words answered over TLS under each custodian's own
# CA; each sentinel armed on the record.
#
# It holds the record it leaves to check.sh, as run.sh does. What it cannot
# show is what only machines show: reports of real chips, keys sealed to
# hardware, the model, the network between clouds, the timings.
#
#   dry-run.sh ring    the primary destroyed, and the ring moves; three
#                      times, each time from the primary the move before made,
#                      no one acting between. Before each move one
#                      candidate's copy can take nothing more (the best by the
#                      board): every custodian leaves it out, and its decision
#                      says why. In the middle of the third the operator stops
#                      everything: every custodian closes its decision, and
#                      nothing moves; at the lift the move is done.
#   dry-run.sh stale   the first server of the list after the primary is
#                      behind: its copy takes nothing more, until it is behind
#                      by more than the rule's lag; every custodian leaves it
#                      out, and the move goes to another server
#   dry-run.sh split   the shares of a move split between two servers, and
#                      come together on one: one share on server 3, one on
#                      server 2; server 3 gives its share up at custodian 1's
#                      asking, and the key comes together on server 2
#   dry-run.sh stranger  another chip given server 2's home does not start as
#                      it; server 3's machine answers at server 2's address,
#                      and no custodian takes what it says there
#   dry-run.sh stop    the operator's stop before an alarm: the model stands;
#                      the primary is destroyed under it, and nothing moves
#   dry-run.sh cut     the primary cut off from its custodians: its sentinel
#                      halts by itself before any of them decides
#   dry-run.sh lift    the operator's stop and its lift: the primary goes on
#                      in the same turn, and nothing has moved
#   dry-run.sh replace a custodian lost between moves: the machine of the
#                      reserve replaces it, and the next move takes its key
#                      from the new set's shares
#   dry-run.sh renew   the operator's next policy, brought while the model
#                      works: each machine started again under it, one after
#                      another; the ring goes on in its turn, and moves under it
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
MODE="${1:-ring}"
case "$MODE" in
  ring|stale|split|stranger|stop|cut|lift|replace|renew) ;;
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
# What a mode needs of the run: a server provisioned and never started, V,
# whose stranger is server S's machine (stranger), the kit's relays in front
# of server 1 and of each custodian (cut), the machine of the reserve under
# a policy that names it (replace).
IDLE=""; RELAYS=no; RESERVE=no
case "$MODE" in
  stranger) V=2 S=3; IDLE=$V ;;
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
# shellcheck source=../drop.sh
. "$KIT/../drop.sh"
cleanup() {
  cleaning "$KIT"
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
# The waits of a mode are a workstation's own: on machines (run.sh) they
# are times TEMPO.
TEMPO=1
echo "$MODE" > "$EVIDENCE/mode.txt"; echo "$TEMPO" > "$EVIDENCE/tempo.txt"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
# What the run is made of — the code and this kit, its records aside — and
# what of it differs from that commit.
git -C "$ROOT" status --porcelain -- cmd internal go.mod go.sum scripts/hardware-test/fleet-ring \
  ':(exclude)scripts/hardware-test/fleet-ring/evidence' > "$EVIDENCE/code-dirty.txt"
# Go stamps a binary as modified when `git status` prints anything; files
# the build does not read are left out of that one question.
( cd "$ROOT" && export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no
  for p in acp-bootstrap sagvd acpctl vgconsole; do go build -trimpath -o "$BIN/$p" "./cmd/$p"; done
  go build -trimpath -o "$BIN/keygen" ./cmd/acp-keygen )
(cd "$BIN" && shasum -a 256 acp-bootstrap sagvd acpctl keygen vgconsole) > "$EVIDENCE/binaries.sha256"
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
for m in $(holders); do machine "$m" "VG_KID=$m" "VG_PORTS=$(ports 5)" "VG_RESERVE=$RESERVE"; done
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
anchors servers
step "   each custodian's keys and identity, its registry anchored at the server the ring starts on"
for m in $(holders); do
  put "$m" "$OP/anchors.json" anchors.json
  put "$m" "$OP/fleet-cas.pem" fleet-cas.pem
  put "$m" "$OP/operator.pem" operator.pem
  put "$m" "$OP/stop-1.json" stop.json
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
# Where each machine that keeps the fleet's keys answers the operator's
# console: itself, and no relay in front of it.
for m in $(holders); do echo "$m=$(cat "$(at "$m" console.txt)")"; done > "$OP/consoles.txt"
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
# begin <machine>: the daemon of a machine of the ring, on what its home holds.
begin() {
  case "$1" in
    server-*) start "$1" acp-bootstrap "$BIN/acp-bootstrap" -config "$(at "$1" config.json)" ;;
    *) start "$1" sagvd "$BIN/sagvd" failover -config "$(at "$1" sagvd.json)" -policy "$(at "$1" policy.json)" -poll 1s -report "$(at "$1" report.json)" ;;
  esac
}
if [ "$RELAYS" = yes ]; then
  for m in relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do
    start "$m" relay python3 "$KIT/relay.py" --listen "127.0.0.1:$(grep VG_PORTS "$W/$m/env" | cut -d"'" -f2)" \
      --target "$W/$m/target" --cut "$W/$m/cut" --log "$W/$m/live/relay.jsonl"
  done
fi
for i in $SERVERS; do
  case " $IDLE " in *" $i "*) note "server $i is provisioned and named by the policy, and not started"; continue ;; esac
  begin "server-$i"
  wait_for 60 "server $i to say it is ready" ready "server-$i"
done
for m in $(holders); do begin "$m"; done
open_console
wait_for 180 "every custodian to hold its share of a generation server 1 sealed in turn 0" held_by_all 1 0
on_screen 1

# --- 6. the mode ----------------------------------------------------------------------------------------------------
# What the modes need of where the machines stand: this workstation's.
# processor_of, degrade_by, degrade, mend (ring): the servers of a
# workstation share its processor and its memory, and a candidate falls
# behind by its copy alone.
processor_of() { echo "this workstation's"; }
degrade_by() { echo copy; }
degrade() { on "server-$2" server.sh stop-copies "$(sentinel_of "$3")-p1-t$4"; note "server $2's copy of the chain of turn $4 takes nothing more"; }
mend() { on "server-$2" server.sh mend-copies "$(sentinel_of "$3")-p1-t$4"; }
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
foreign_refused() { ! kill -0 "$(cat "$W/pids/foreign@acp-bootstrap.pid")" 2>/dev/null && grep -q "this machine is not fleet server $V as policy serial 1 pins it" "$W/foreign/live/acp-bootstrap.log"; }

# foreign_server: another chip given server V's home — its sentinel's key
# too —: a seed of its own, and the rest as server V has it. It is to end by
# itself.
foreign_server() {
  machine foreign
  head -c 32 /dev/urandom > "$W/foreign/tee.seed" && chmod 600 "$W/foreign/tee.seed"
  reconfigured "server-$V" foreign "c['tee']['seed_path'] = '$W/foreign/tee.seed'"
  touch "$W/foreign/stopped"
  start foreign acp-bootstrap "$BIN/acp-bootstrap" -config "$W/foreign/config.json"
}
# stranger_at_victim: server S's machine — its chip, its sentinel's key —
# listening where the policy names server V.
stranger_at_victim() {
  local two health
  read -r two _ <<< "$(grep VG_PORTS "$W/server-$V/env" | cut -d"'" -f2)"
  read -r health <<< "$(ports 1)"
  machine stranger "VG_PORTS=$two $health"
  mkdir -p "$W/stranger/restored" "$W/stranger/chains" "$W/stranger/model"
  reconfigured "server-$S" stranger "c['http']['listen_address'] = '127.0.0.1:$two'; c['health']['listen_address'] = '127.0.0.1:$health'; c['genome']['restore_dir'] = '$W/stranger/restored'; c['genome']['ring']['chains_dir'] = '$W/stranger/chains'; c['genome']['ring']['model_dir'] = '$W/stranger/model'"
  start stranger acp-bootstrap "$BIN/acp-bootstrap" -config "$W/stranger/config.json"
  wait_for 60 "server $S's machine to answer at server $V's address" ready stranger
}

# cut_off_primary / join_custodians: the policy names server 1 and each
# custodian at a relay of the kit's (RELAYS=yes); the relays are cut, and
# those of the custodians join again.
cut_off_primary() {
  local r
  for r in relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do touch "$W/$r/cut"; done
  note "the relays in front of server 1 and of every custodian are cut"
}
join_custodians() {
  local r
  for r in relay-custodian-1 relay-custodian-2 relay-custodian-3; do rm -f "$W/$r/cut"; done
  note "the relays in front of the custodians carry again; server 1's stays cut"
}

# word_of <machine>: the word the machine answers with at its listener, over
# TLS, held to the operator's bundle of the custodians' certificates.
word_of() {
  python3 - "$OP/word-cas.pem" "$(cat "$(at "$1" endpoint.txt)")/v1/custody/word" <<'PY'
import ssl, sys, urllib.request
print(urllib.request.urlopen(sys.argv[2], context=ssl.create_default_context(cafile=sys.argv[1]), timeout=5).read().decode())
PY
}
# shellcheck source=modes.sh
. "$KIT/modes.sh"
"mode_$MODE"

# --- 7. the record --------------------------------------------------------------------------------------------------
step "7. the record: the operator's, each machine's public records and logs; the custodians' logs once they are stopped"
close_console
cp "$OP"/policy*.json "$OP"/policy*.txt "$OP"/fleet.txt "$OP"/custodians.txt "$OP"/identity-*.json "$OP"/stop-*.json \
  "$OP/word-cas.pem" "$OP/fleet-cas.pem" "$OP/anchors.json" "$OP"/fleet*.vgpass "$EVIDENCE/operator/"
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
  json "$W/$m/identity.json" 'd["audit_public_key_pem"].rstrip()' > "$d/audit-public-key.pem"
  "$BIN/acpctl" audit verify --audit "$W/$m/xcc-audit.db" --audit-pubkey "$d/audit-public-key.pem" --audit-kid "$m-audit" --json > "$d/audit-verify.json"
  cp "$W/$m/xcc-audit.db" "$d/"
done
for m in stranger foreign relay-server-1 relay-custodian-1 relay-custodian-2 relay-custodian-3; do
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
