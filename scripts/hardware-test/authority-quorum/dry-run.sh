#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's dry run: the five machines of run.sh as plain
# processes of one workstation, each in a directory of its own, with a
# simulated TEE, a directory where the run's bucket would be, and a tree of
# files where the model would be. No hardware and no cloud.
#
# It runs the machines' own scripts — primary.sh, custodian.sh, standby.sh
# and operator.sh, the ones run.sh boots — and holds the record they leave
# to check.sh, as run.sh does. What it cannot show is what only a chip
# shows: real reports, keys sealed to hardware, the model, the timings.
#
#   dry-run.sh            the acceptance: the primary and custodian 1 lost at once,
#                         and the standby goes on by itself after the restore
#   dry-run.sh alone      the primary and custodian 1 lost, custodian 2 away: custodian 3
#                         alone gives no key and is a custodian still; killed in the
#                         middle of a failover it goes on, and with custodian 2 back
#                         the two give the key
#   dry-run.sh behind     a standby two generations behind, and a custodian
#                         whose copy of the outbox has lost its oldest record
#   dry-run.sh quarantine the policy distrusts what was sealed shortly before the
#                         trigger: the two custodians refuse the newest generation,
#                         the standby steps back, and the one before comes back
#   dry-run.sh restart    the sentinel is killed, its tripwire touched while it is
#                         down, and started again: it reports, and the custodians
#                         fail over on its report
#   dry-run.sh rearmed    the sentinel is stopped and its tripwire armed again with
#                         no policy; while it speaks on, on that arming, the two
#                         custodians are killed and started again, and go on from
#                         the sentinel's last word that they kept: they refuse what
#                         it seals from then on, the standby steps back, and the
#                         generation before comes back
#   dry-run.sh follows    all three custodians alive; one has lost the key its share
#                         of the newest generation was dealt to, and another has that
#                         share spoiled in its copy: the second mends its copy from
#                         the standby and gives the key with the third, the standby
#                         goes on; the first follows them, and holds its share of the
#                         state the standby then seals anew
#   dry-run.sh word       custodians 2 and 3 are away while generation 2 is sealed and
#                         come back with copies that end at generation 1; the path to
#                         the standby does not carry the sentinel's later word for a
#                         time: neither refuses, and once it is carried generation 2
#                         comes back
#
#   dry-run.sh replace    part two of the kit, its first act: the acceptance under a
#                         policy that names a reserve of one machine. Once the two
#                         custodians that stay hold the one lost with the primary
#                         lost, the replacement they open by themselves brings the
#                         machine of the reserve into its place; the standby's
#                         sentinel deals to the set it leaves, and all three hold
#                         what it deals
#   dry-run.sh replace-stranger
#                         what part two refuses: a machine no policy names is
#                         not heard. Machine X, with keys and a chip of its own,
#                         stands where the policy says the machine of the reserve
#                         answers — the run's path there leads to it — while the
#                         two custodians that stay open the replacement: each
#                         refuses what it answers, saying why, and gives it
#                         nothing; then the path leads to the machine of the
#                         reserve, and the replacement brings it in
#   dry-run.sh replace-alone
#                         what part two refuses: one custodian alone brings no
#                         machine in and gives no key. Under that policy the
#                         primary and custodians 1 and 3 are lost at once;
#                         custodian 2 releases its share, which is no key, and the
#                         standby restores nothing; it holds 1 and 3 lost, finds
#                         neither decided lost — no other custodian holds them so —
#                         and opens no replacement; the machine of the reserve has
#                         nothing of a re-dealing
#
#   dry-run.sh <mode> three-clouds
#                         the layout of run.sh's three clouds, as far as a
#                         workstation has it: custodians 2 and 3 each on a store
#                         of its own, and the run's postman (postman.sh, the
#                         script run.sh boots) carrying between those and the
#                         directory that stands for the bucket. The chips are
#                         simulated ones all the same
#   dry-run.sh preflight three-clouds
#                         run.sh's preflight of that layout: the three
#                         custodians and the postman alone, each custodian as
#                         far as its own keys
#
#   VG_KEEP=1   leave the run's directory for a look, also when it passes
#   VG_BACK_AFTER=<seconds>
#               with follows: the custodian whose key is gone is started
#               again that long after the primary is lost. With more than
#               the policy's time to hold a custodian lost — twelve seconds
#               here — the two others hold it lost and then hear it again,
#               as they may of a server that is slow to start; training on
#               the standby waits for its word all the same, and the run
#               shows the same order
set -euo pipefail
MODE="${1:-quorum}"
case "$MODE" in quorum|alone|behind|quarantine|restart|rearmed|word|follows|replace|replace-alone|replace-stranger|preflight) ;; *) echo "mode must be quorum, alone, behind, quarantine, restart, rearmed, word, follows, replace, replace-alone, replace-stranger or preflight; got $MODE"; exit 2 ;; esac
LAYOUT="${2:-one-cloud}"
case "$LAYOUT" in one-cloud|three-clouds) ;; *) echo "the layout is one-cloud or three-clouds; got $LAYOUT"; exit 2 ;; esac
[ "$MODE" != preflight ] || [ "$LAYOUT" = three-clouds ] || { echo "the preflight is of the layout of three clouds: dry-run.sh preflight three-clouds"; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
# What a custodian reads of the store is named twice, in the same words: by
# the postman that carries it (postman.sh) and by the check that holds a
# record to it (check.sh). No run is begun on two lists that differ.
[ "$(grep -m1 "^READS='" "$HERE/postman.sh")" = "$(grep -m1 "^READS='" "$HERE/check.sh")" ] \
  || { echo "postman.sh and check.sh do not name the same as what a custodian reads of the store (READS)"; exit 2; }
ROOT="${VG_ROOT:-$(cd "$HERE/../../.." && pwd)}"
W="$(mktemp -d)"
SHARE="$W/share"; BIN="$W/bin"; OP="$W/operator"; EVIDENCE="$W/evidence"
mkdir -p "$SHARE" "$BIN" "$OP/in" "$EVIDENCE"
RESULT=FAIL
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
# A machine of the run leads a process group of its own (start), and so
# does the guard below. What a machine started — the loops that carry its
# outbox, its sagvd, what acp-bootstrap ran — is in its group, whoever its
# parent is by now, and ends with it: a machine that is killed alone
# leaves its loops running, on a directory that is gone, for good.
LEADS='import os, sys; os.setpgid(0, 0); os.execvp(sys.argv[1], sys.argv[1:])'
# machines: the process groups of the run's machines that have a process
# of this kit or of this run in them still. A number that has come round
# to another group names no machine.
machines() {
  local f g m
  for f in "$W"/*.pid; do
    [ -f "$f" ] || continue
    g="$(cat "$f")"
    m="$(pgrep -g "$g" 2>/dev/null | paste -sd, -)" || true
    [ -n "$m" ] || continue
    if ps -o command= -p "$m" 2>/dev/null | grep -F -e "$HERE/" -e "$W/" > /dev/null; then echo "$g"; fi
  done
  return 0
}
# running: what of the run runs still — in the group of one of its
# machines, or named with the run's directory.
running() {
  local g p
  { for g in $(machines); do pgrep -g "$g" || true; done; pgrep -f "$W/" || true; } 2>/dev/null | sort -u | while read -r p; do
    case "$(ps -o stat= -p "$p" 2>/dev/null)" in ""|Z*) ;; *) echo "$p" ;; esac
  done
  return 0
}
# stop: every machine of the run ends, with all it started — asked first,
# and then not asked. It says whether nothing of the run runs after that.
stop() {
  local g n=0
  for g in $(machines); do kill -TERM -- "-$g" 2>/dev/null || true; done
  pkill -f "$W/" 2>/dev/null || true
  until [ -z "$(running)" ] || [ "$n" -ge 5 ]; do sleep 0.2; n=$((n + 1)); done
  for g in $(machines); do kill -KILL -- "-$g" 2>/dev/null || true; done
  pkill -KILL -f "$W/" 2>/dev/null || true
  n=0
  until [ -z "$(running)" ] || [ "$n" -ge 25 ]; do sleep 0.2; n=$((n + 1)); done
  [ -z "$(running)" ]
}
# ended: the run's machines are stopped. A run that leaves a process
# behind has not passed, whatever its record says.
ended() {
  local p
  if stop; then return 0; fi
  log "   processes of the run are running still, after its machines were stopped:"
  for p in $(running); do ps -o pid=,pgid=,command= -p "$p" 2>/dev/null | cut -c1-160; done
  return 1
}
GUARD=""
cleanup() {
  set +e
  [ -z "$GUARD" ] || kill -KILL -- "-$GUARD" 2>/dev/null
  pkill -P $$ 2>/dev/null
  ended || RESULT=FAIL
  if [ "$RESULT" = PASS ] && [ -z "${VG_KEEP:-}" ]; then rm -rf "$W"; else echo "left for a look: $W"; fi
}
trap cleanup EXIT
# A run that is killed outright cleans up nothing. The guard waits for this
# process to be gone, and stops the machines of the run then.
# shellcheck disable=SC2016  # the words after the functions are the guard's to read, not this shell's
env "W=$W" "HERE=$HERE" python3 -c "$LEADS" bash -c "$(declare -f machines running stop)"'
while kill -0 "$1" 2>/dev/null; do sleep 1; done
stop' guard "$$" < /dev/null > /dev/null 2>&1 &
GUARD=$!

has() { [ -f "$SHARE/$1" ]; }
# wait_obj <object> <seconds> <what is waited for>
wait_obj() {
  local n=0 f g
  until has "$1"; do
    # A machine that reports FAILED ends the run, as it does in run.sh.
    for f in "$SHARE"/out/*/FAILED; do
      [ -e "$f" ] || continue
      log "   $(basename "$(dirname "$f")") reported FAILED while waiting for $3"
      for g in "$W"/*.log; do echo "--- $(basename "$g")"; tail -6 "$g"; done
      exit 1
    done
    n=$((n + 1))
    if [ "$n" -gt $(( $2 * 5 )) ]; then
      log "   TIMEOUT waiting for $3"
      for f in "$W"/*.log; do echo "--- $(basename "$f")"; tail -6 "$f"; done
      exit 1
    fi
    sleep 0.2
  done
}
put() { mkdir -p "$(dirname "$SHARE/$2")"; cp "$1" "$(dirname "$SHARE/$2")/.$(basename "$2").part" && mv "$(dirname "$SHARE/$2")/.$(basename "$2").part" "$SHARE/$2"; }
say() { echo "$2" > "$W/.say"; put "$W/.say" "$1"; }
# progress <custodian> <field>: one number of what that custodian last said of its record
progress() { sed -n "s/.*$2=\([0-9]*\).*/\1/p" "$SHARE/progress/custodian-$1.txt" 2>/dev/null | head -1; }

log "== 0. build sagvd, acp-compute, acp-bootstrap, acpctl and keygen for this machine — mode: $MODE, layout: $LAYOUT"
( cd "$ROOT" && for b in sagvd acp-compute acp-bootstrap acpctl; do go build -o "$BIN/$b" "./cmd/$b"; done && go build -o "$BIN/keygen" ./cmd/acp-keygen )
# And machine X's program, in the run of a machine no policy names.
[ "$MODE" != replace-stranger ] || ( cd "$ROOT" && go build -o "$BIN/stranger" ./scripts/hardware-test/authority-quorum/stranger )
echo "$MODE" > "$EVIDENCE/mode.txt"
echo "$LAYOUT" > "$EVIDENCE/layout.txt"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt" 2>/dev/null || true

log "== 1. the operator: its key, a stop list that stops nothing, the deployment's transport material"
bash "$HERE/operator.sh" keys "$OP" "$BIN/acpctl" "$BIN/keygen"
for f in operator.pem stop.json; do put "$OP/$f" "handoff/operator/$f"; done
for f in server.crt server.key ca.crt xcc_token client.crt client.key; do put "$OP/transport/$f" "handoff/operator/transport/$f"; done
LOST_WITH=1; LEFT="2 3"
# In the run where a custodian follows the others no custodian is lost,
# one — KEYLESS, as lib.sh has it — has lost the key of its share, and
# another — MENDED — has its share spoiled in its copy.
KEYLESS=2
MENDED=3
[ "$MODE" != follows ] || { LOST_WITH=""; LEFT="1 2 3"; }
# In the run under a reserve with one custodian left the primary and
# custodians 1 and 3 are lost at once, and custodian 2 — ALONE, as lib.sh
# has it — is left alone.
ALONE=2
[ "$MODE" != replace-alone ] || { LOST_WITH="1 3"; LEFT="$ALONE"; }
# The machine of the reserve (lib.sh, SPARE), under a policy that names
# one: a fourth machine of the custodians' kind.
SPARE=4; SPARES=""; case "$MODE" in replace|replace-alone|replace-stranger) SPARES="$SPARE" ;; esac
# How long a custodian's decision is open (run.sh): thirty seconds here in
# the run with one custodian alone, twenty in the run under a reserve with
# one left — the custodian takes no round of a re-dealing while a decision
# of its own is open, so that it asks whether the others hold the two lost
# between its decisions —, the policy's own fifteen minutes else.
LIFE=""; [ "$MODE" != alone ] || LIFE=30s; [ "$MODE" != replace-alone ] || LIFE=20s
# The run of the quarantine (run.sh): twenty seconds here. Generation 1 is
# older than that when the primary is lost, and generation 2 younger with
# QMARGIN seconds to spare.
QUARANTINE=""; QSEC=0; QMARGIN=5
[ "$MODE" != quarantine ] || { QUARANTINE=20s; QSEC=20; }
# What is a trigger, and the grace of a sentinel that said `stopped`
# (run.sh): a compromise report in the run of the sentinel started again;
# twenty seconds of grace here in the run of the sentinel armed again —
# within it the custodians are killed and started again, and each gives
# the whole of it again from its start.
TRIGGER=silence; [ "$MODE" != restart ] || TRIGGER=report
GRACE=60s; [ "$MODE" != rearmed ] || GRACE=20s
# How long a custodian goes without an answer of another before it holds it
# lost (run.sh): twelve seconds here, and a question every two.
LOST_AFTER=12s
# sealed_at <generation>: when the primary's sentinel sealed it, as the
# primary said it, in seconds since the epoch.
sealed_at() {
  python3 -c 'import calendar, re, sys, time
m = re.search(r"sealed_at=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", open(sys.argv[1]).read())
print(calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")))' "$SHARE/progress/primary-generation-$1"
}
say handoff/lost-with-the-primary "$LOST_WITH"

[ "$MODE" = preflight ] || log "== 2. the five machines, each in a directory of its own"
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
start() { # start <name> <script> [VAR=value...]
  local name="$1" script="$2"; shift 2
  mkdir -p "$W/$name"
  env VG_WHERE=here "VG_MODE=$MODE" "VG_H=$W/$name" "VG_BIN=$BIN" VG_TEE=simulated VG_ADDR=127.0.0.1 "VG_SHARE=$SHARE" "$@" \
    python3 -c "$LEADS" bash "$HERE/$script" > "$W/$name.log" 2>&1 &
  echo $! > "$W/$name.pid"
}
# Which custodians stand where the run's store does not reach: each has a
# store of its own, and the postman carries.
AFAR=""; [ "$LAYOUT" != three-clouds ] || AFAR="2 3"
if [ "$MODE" = preflight ]; then
  # run.sh's preflight: the three custodians and the postman alone. Each
  # custodian makes its keys, and its part is over.
  log "== 2. the preflight: the three custodians — $AFAR each on a store of its own — and the postman"
  start custodian-1 custodian.sh VG_INDEX=1 "VG_PORTS=$(port) $(port) $(port) $(port)"
  for i in $AFAR; do start "custodian-$i" custodian.sh "VG_INDEX=$i" "VG_PORTS=$(port) $(port) $(port) $(port)" "VG_SHARE=$W/store-$i" VG_CARRIED=yes; done
  start postman postman.sh "VG_REMOTES=$(for i in $AFAR; do echo "$i local $W/store-$i"; done)"
  for i in 1 $AFAR; do wait_obj "out/custodian-$i/DONE" 60 "custodian $i to make its keys"; done
  say handoff/postman-stop now
  wait_obj out/postman/DONE 30 "the postman to finish"
  log "== 3. the record"
  { for i in 1 $AFAR; do echo "custodian-$i=DONE"; done; echo postman=DONE; } > "$EVIDENCE/legs.txt"
  for leg in $(for i in 1 $AFAR; do echo "custodian-$i"; done) postman; do
    mkdir -p "$EVIDENCE/$leg"
    [ ! -f "$SHARE/out/$leg.tgz" ] || tar -C "$EVIDENCE/$leg" -xzf "$SHARE/out/$leg.tgz"
  done
  if bash "$HERE/check.sh" "$EVIDENCE" && ended; then RESULT=PASS; fi
  if [ "$RESULT" = PASS ]; then echo "DRY RUN ($MODE): PASS"; exit 0; else echo "DRY RUN ($MODE): FAIL"; exit 1; fi
fi
for i in 1 2 3; do
  OWN=(); case " $AFAR " in *" $i "*) OWN=("VG_SHARE=$W/store-$i" VG_CARRIED=yes) ;; esac
  start "custodian-$i" custodian.sh "VG_INDEX=$i" "VG_PORTS=$(port) $(port) $(port) $(port)" ${OWN[@]+"${OWN[@]}"}
done
# The machine of the reserve has a fifth port: its word's own, on the
# loopback, where the run's path stands in front of it (replace-stranger).
for i in $SPARES; do start "custodian-$i" custodian.sh "VG_INDEX=$i" "VG_PORTS=$(port) $(port) $(port) $(port) $(port)"; done
# Machine X, which no policy names (stranger.sh).
[ "$MODE" != replace-stranger ] || start stranger stranger.sh "VG_PORTS=$(port)"
start standby standby.sh "VG_PORTS=$(port) $(port) $(port)"
start primary primary.sh
if [ -n "$AFAR" ]; then
  log "   and the postman, between the run's store and the stores of custodians $AFAR"
  start postman postman.sh "VG_REMOTES=$(for i in $AFAR; do echo "$i local $W/store-$i"; done)"
fi

log "== 3. the operator signs the policy from what the machines hand over: three custodians, a threshold of two"
for i in 1 2 3; do
  wait_obj "handoff/custodian-$i/endpoint" 60 "custodian $i's identity"
  mkdir -p "$OP/in/custodian-$i"
  # And the certificate it answers its word under, as run.sh takes it.
  cp "$SHARE/handoff/custodian-$i/identity.json" "$SHARE/handoff/custodian-$i/endpoint" "$SHARE/handoff/custodian-$i/word.crt" "$OP/in/custodian-$i/"
  echo "site-$i" > "$OP/in/custodian-$i/place"
done
for i in $SPARES; do
  # The machine of the reserve: named in the policy as a custodian is, in
  # its own place, and taken in the place of a custodian that is lost.
  wait_obj "handoff/custodian-$i/endpoint" 60 "machine $i's identity"
  mkdir -p "$OP/in/reserve-1"
  cp "$SHARE/handoff/custodian-$i/identity.json" "$SHARE/handoff/custodian-$i/endpoint" "$SHARE/handoff/custodian-$i/word.crt" "$OP/in/reserve-1/"
  echo "site-$i" > "$OP/in/reserve-1/place"
done
wait_obj handoff/standby/destination.json 60 "the standby's identity"
wait_obj handoff/primary/sentinel-identity.json 60 "the primary's sentinel"
mkdir -p "$OP/in/standby" "$OP/in/primary"
cp "$SHARE/handoff/standby/destination.json" "$OP/in/standby/"
if [ "$MODE" = quorum ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
  # The standby's own sentinel, which the policy names: it goes on by itself.
  wait_obj handoff/standby/sentinel-identity.json 30 "the standby's own sentinel"
  cp "$SHARE/handoff/standby/sentinel.pem" "$SHARE/handoff/standby/sentinel-identity.json" "$OP/in/standby/"
fi
wait_obj handoff/primary/sentinel-arm.json 30 "the arming of the primary's sentinel"
cp "$SHARE/handoff/primary/sentinel.pem" "$SHARE/handoff/primary/sentinel-identity.json" "$SHARE/handoff/primary/sentinel-arm.json" "$OP/in/primary/"
bash "$HERE/operator.sh" policy "$OP" "$BIN/acpctl" simulated EXACT 4s "$LIFE" "$QUARANTINE" "$TRIGGER" "$GRACE" "$LOST_AFTER"
# The certificates the custodians answer under, which every machine that
# asks one verifies its endpoint with (run.sh puts them alike).
put "$OP/word-cas.pem" handoff/operator/word-cas.pem
# The anchors first: a machine that has the policy finds them there.
put "$OP/anchors.json" handoff/operator/anchors.json
put "$OP/failover.json" handoff/operator/failover.json
mkdir -p "$EVIDENCE/operator" && cp "$OP/failover.json" "$OP/failover-verify.txt" "$OP/operator.pem" "$OP/stop.json" "$OP/anchors.json" "$EVIDENCE/operator/"

log "== 4. three generations, each sealed in shares and held by the three custodians"
for i in 1 2 3; do wait_obj "progress/custodian-$i-answers" 60 "custodian $i to answer for its word"; done
# Each custodian asks the two others, and takes their answers (run.sh).
for i in 1 2 3; do wait_obj "progress/custodian-$i-hears" 60 "custodian $i to hear the two other custodians"; done
log "   the three custodians hear each other"
for i in $SPARES; do wait_obj "progress/custodian-$i-armed" 60 "machine $i to be armed as the policy's reserve"; log "   machine $i is armed as the policy's reserve"; done
say handoff/proceed-0 go
wait_obj progress/primary-generation-0 90 "generation 0 sealed and held"
say handoff/proceed-1 go
wait_obj progress/primary-generation-1 90 "generation 1 sealed and held"
if [ "$MODE" = behind ]; then
  log "   custodian 2's copy of the outbox loses its oldest record"
  say handoff/trim now
  wait_obj progress/custodian-2-trimmed 60 "custodian 2's copy trimmed"
fi
if [ "$MODE" = quarantine ]; then
  T1="$(sealed_at 1)"; WAIT=$(( T1 + QSEC + 2 - $(date +%s) ))
  log "   the quarantine is $QUARANTINE: generation 2 is made once generation 1 is older than that (in $WAIT s)"
  [ "$WAIT" -le 0 ] || sleep "$WAIT"
fi
if [ "$MODE" = word ]; then
  # What a custodian destroys between failovers it destroys before it goes
  # away: its escrow key of the policy, which no generation was dealt to.
  # The standby holds generation 1 whole, and the keys of generations 0
  # and 1 are both kept: the one before the newest is what a step back
  # would ask for.
  for i in $LEFT; do
    n=0
    until [ "$(progress "$i" destroyed)" -ge 1 ] 2>/dev/null; do
      n=$((n + 1)); [ "$n" -le 300 ] || { log "   TIMEOUT: custodian $i destroyed $(progress "$i" destroyed) keys"; tail -5 "$W/custodian-$i/failover.log"; exit 1; }
      sleep 0.2
    done
  done
  log "   custodians $LEFT go away before generation 2: sagvd failover stopped, and their copies of the outbox take nothing more"
  say handoff/away now
  for i in $LEFT; do wait_obj "progress/custodian-$i-away" 30 "custodian $i to be away"; done
fi
say handoff/proceed-2 go
wait_obj progress/primary-generation-2 90 "generation 2 sealed and held"
wait_obj progress/primary-ready 30 "the primary ready"

log "== 5. between failovers: what the custodians destroy, and on whose word"
if [ "$MODE" = behind ]; then
  # The standby holds generation 0 and nothing later: time for a custodian
  # to ask it several times over, and to destroy what it would.
  sleep 8
elif [ "$MODE" = word ]; then
  # The two that will be left are away: what they destroyed, they destroyed
  # before they went.
  sleep 2
else
  # The standby holds generation 2: the key of generation 0 goes, beside
  # the escrow key of the policy.
  for i in 2 3; do
    n=0
    until [ "$(progress "$i" destroyed)" -ge 2 ] 2>/dev/null; do
      n=$((n + 1)); [ "$n" -le 300 ] || { log "   TIMEOUT: custodian $i destroyed $(progress "$i" destroyed) keys"; tail -5 "$W/custodian-$i/failover.log"; exit 1; }
      sleep 0.2
    done
  done
fi
for i in 1 2 3; do log "   custodian $i: $(cat "$SHARE/progress/custodian-$i.txt" 2>/dev/null)"; done

case "$MODE" in
restart) log "== 6. the primary's sentinel is killed, its tripwire touched while it is down, and started again; custodian(s) $LOST_WITH lost at that moment" ;;
rearmed) log "== 6. the primary's sentinel is stopped, its tripwire touched and armed again without a policy, and started again; custodian(s) $LOST_WITH lost at that moment" ;;
follows) log "== 6. custodian $KEYLESS loses the key its share of generation 2 was dealt to, and custodian $MENDED's share of it is spoiled in its copy of the outbox; then the primary is lost, and no custodian with it" ;;
*) log "== 6. the primary is lost, and with it custodian(s) $LOST_WITH — at the same moment" ;;
esac
if [ "$MODE" = follows ]; then
  say handoff/before-the-loss now
  wait_obj "progress/custodian-$KEYLESS-ready" 60 "custodian $KEYLESS to have lost the key of its share"
  wait_obj "progress/custodian-$MENDED-ready" 60 "custodian $MENDED's share to be spoiled in its copy"
fi
if [ "$MODE" = alone ]; then
  log "   before that custodian 2 goes away: its sagvd failover is stopped"
  say handoff/away now
  wait_obj progress/custodian-2-away 30 "custodian 2 to be away"
fi
if [ "$MODE" = quarantine ]; then
  T2="$(sealed_at 2)"; NOW="$(date +%s)"
  log "   generation 1 was sealed $(( NOW - T1 )) s ago and generation 2 $(( NOW - T2 )) s ago; the quarantine is $QSEC s"
  if [ $(( NOW - T1 )) -le "$QSEC" ] || [ $(( NOW - T2 )) -ge $(( QSEC - QMARGIN )) ]; then
    log "   the run did not keep its timing: generation 1 is to be older than the quarantine and generation 2 younger, with $QMARGIN s to spare. It would show nothing, and ends here"
    exit 1
  fi
fi
say handoff/lose-now now
wait_obj out/primary/DONE 30 "the primary's record"
if [ "$MODE" = rearmed ]; then
  # The sentinel speaks on, on the arming no policy names, and what it
  # sealed there is sent. The custodians that are left are killed at that
  # moment and started again (ADR 0042, step 9g): within the policy's
  # grace, which runs from the sentinel's word that it was stopped.
  log "   the sentinel speaks on the arming no policy names: custodians $LEFT are killed, and started again"
  say handoff/start-again now
  for i in $LEFT; do wait_obj "progress/custodian-$i-started-again" 30 "custodian $i to be killed and started again"; done
fi
# As run.sh: each lost machine's record is in the store, and the run says so.
for i in $LOST_WITH; do wait_obj "out/custodian-$i/LOST" 30 "custodian $i's record"; say "handoff/record-taken-custodian-$i" now; done

log "== 7. what the custodians that are left do, each by itself"
if [ "$MODE" = quorum ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
  if [ "$MODE" = follows ]; then
    log "   custodians 1 and $MENDED give the key — $MENDED once it has taken the shares its record names from the standby; custodian $KEYLESS, whose share is dealt to a key it no longer has, releases nothing — and follows them once the standby has gone on: each records the chain, and holds its share of the state the standby's sentinel then seals anew"
  else
    log "   and after the restore: the standby goes on by itself, and each custodian records the chain it continues"
  fi
  if [ "$MODE" = replace ]; then
    # Training on the standby waits for machine SPARE (standby.sh): the run
    # shows the order of the servers, whatever the pace of its machines.
    log "   training on the standby waits: the two that stay replace custodian $LOST_WITH, machine $SPARE comes into its place, decides by itself on the silence of the primary, and sees the restore confirmed by the receipt that names its share refused"
    for i in $SPARES; do wait_obj "progress/custodian-$i-came-in" 240 "machine $i of the reserve to come into the set"; done
    for i in $SPARES; do wait_obj "progress/custodian-$i-confirmed" 120 "machine $i to decide by itself and see the restore confirmed by the receipt that names its share refused"; done
    log "   machine $SPARE came into the set and saw the restore confirmed: training on the standby is let go"
  fi
  for i in $LEFT; do wait_obj "progress/custodian-$i-continued" 120 "custodian $i to record the chain the standby continues"; done
  wait_obj progress/standby-went-on 120 "the standby to have gone on"
  for i in $LEFT; do log "   custodian $i: $(cat "$SHARE/progress/custodian-$i.txt" 2>/dev/null)"; done
  if [ -n "$LOST_WITH" ]; then
    # Each of the two that are left records that it holds lost the
    # custodian that was lost with the primary (run.sh).
    for i in $LEFT; do wait_obj "progress/custodian-$i-holds-lost" 120 "custodian $i to record that it holds custodian(s) $LOST_WITH lost"; done
    log "   custodians $LEFT each hold custodian(s) $LOST_WITH lost, by their own logs"
  fi
  if [ "$MODE" = replace-stranger ]; then
    log "   machine X stands where the policy says machine $SPARE of the reserve answers: the run's path there leads to it"
    for i in $LEFT; do wait_obj "progress/custodian-$i-refused-stranger" 120 "custodian $i to refuse what machine X answers for the reserve"; done
    for i in $LEFT; do wait_obj "progress/custodian-$i-held-back" 120 "custodian $i to say that the agreement of the reserve has not come"; done
    wait_obj progress/stranger-asked 60 "machine X to be asked for a key by each custodian left, and answered a parcel by each"
    log "   custodians $LEFT each refused what machine X answered, and say why; the path leads to machine $SPARE again, and machine X is gone"
    say handoff/path-to-the-reserve now
    wait_obj "progress/custodian-$SPARE-path-to-itself" 30 "the path to lead to machine $SPARE"
    say handoff/stranger-gone now
    wait_obj out/stranger/DONE 30 "machine X's record"
  fi
  if [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
    log "   with no person: the two that stay replace custodian $LOST_WITH — machine $SPARE of the reserve comes into its place, and the shares are dealt anew"
    for i in $SPARES; do wait_obj "progress/custodian-$i-came-in" 240 "machine $i of the reserve to come into the set"; done
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-stood" 120 "the re-dealing to stand for machine $i"; done
    log "   the re-dealing stood for machines $SPARES $LEFT: machine $SPARE is a custodian in place $(cat "$SHARE/progress/custodian-$SPARE-came-in" 2>/dev/null)"
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-whole" 180 "all of the replacement on machine $i's log: generations in force, a share held of what the standby's sentinel deals to the set the re-dealing left, and the keys of the old shares destroyed"; done
    for i in $SPARES $LEFT; do log "   machine $i: $(cat "$SHARE/progress/custodian-$i.txt" 2>/dev/null)"; done
  fi
  if [ "$MODE" = replace ]; then
    log "== 7b. the operator's next policy: B, which went on, its primary; a new standby, C; the set in force its custodians"
    start standby-c standby.sh VG_ROLE=next "VG_PORTS=$(port) $(port) $(port)"
    wait_obj handoff/standby-c/destination.json 90 "the identity of the next standby, C"
    wait_obj handoff/standby/sentinel-arming 60 "the arming B's sentinel stands on"
    mkdir -p "$OP/in/standby-c" "$OP/in/next"
    cp "$SHARE/handoff/standby-c/destination.json" "$OP/in/standby-c/"
    cp "$SHARE/handoff/standby/sentinel-arming" "$OP/in/standby/sentinel-arming"
    # The set in force, by place: machine SPARE in the place the re-dealing
    # gave it, the two that stayed in theirs.
    { echo "$(cat "$SHARE/progress/custodian-$SPARE-came-in") reserve-1"; for i in $LEFT; do echo "$i custodian-$i"; done; } > "$OP/in/next/set.txt"
    bash "$HERE/operator.sh" next "$OP" "$BIN/acpctl" simulated EXACT 4s "$GRACE" "$LOST_AFTER"
    [ ! -s "$OP/word-cas-2.pem" ] || put "$OP/word-cas-2.pem" handoff/operator/word-cas-2.pem
    put "$OP/anchors-2.json" handoff/operator/anchors-2.json
    put "$OP/failover-2.json" handoff/operator/failover-2.json
    cp "$OP/failover-2.json" "$OP/failover-2-verify.txt" "$OP/anchors-2.json" "$EVIDENCE/operator/"
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-armed-2" 60 "machine $i to be armed under the next policy"; done
    log "   machines $SPARES $LEFT are armed under the next policy; B's sentinel is started again under it, and training goes on there once more"
    wait_obj progress/standby-sealed-2 180 "B to seal under the next policy, and the three to hold it"
    log "   generation $(cat "$SHARE/progress/standby-sealed-2") sealed by B under the next policy, held by machines $SPARES $LEFT"
    SECOND_LOST="${LEFT%% *}"; GIVE_2="$SPARES ${LEFT#* }"
    log "== 7c. B and custodian $SECOND_LOST are lost at once"
    say handoff/lost-with-b "$SECOND_LOST"
    say handoff/lose-now-2 now
    wait_obj out/standby/LOST 60 "B's record"; say handoff/record-taken-standby now
    wait_obj "out/custodian-$SECOND_LOST/LOST" 60 "custodian $SECOND_LOST's record"; say "handoff/record-taken-custodian-$SECOND_LOST" now
    say handoff/lost now
    log "== 7d. what machines $GIVE_2 do, each by itself: decide on B's silence, and give the key to C"
    for i in $GIVE_2; do wait_obj "progress/custodian-$i-restored-2" 180 "machine $i to see the restore at C confirmed"; done
    wait_obj progress/standby-c-restored 120 "C to say what it restored"
    log "   C restored generation $(cat "$SHARE/progress/custodian-$SPARE-restored-2"): $(cat "$SHARE/progress/standby-c-restored")"
  fi
  say handoff/wrap-up now
  if [ "$MODE" = replace ]; then
    for i in $GIVE_2; do wait_obj "out/custodian-$i/DONE" 60 "machine $i to finish"; done
    wait_obj out/standby-c/DONE 60 "C to finish"
  else
    for i in $LEFT $SPARES; do wait_obj "out/custodian-$i/DONE" 60 "custodian $i to finish"; done
  fi
elif [ "$MODE" = replace-alone ]; then
  log "   custodian $ALONE alone: it decides and releases its share, which is no key; its decision runs out its life ($LIFE), and it is a custodian still"
  wait_obj "progress/custodian-$ALONE-released" 120 "custodian $ALONE to release its share"
  wait_obj progress/standby-released 30 "the standby to say what it holds of that share"
  wait_obj "progress/custodian-$ALONE-act-one" 120 "custodian $ALONE's decision to run out"
  wait_obj progress/standby-act-one 30 "the standby to say what it holds with that decision run out"
  log "   between its decisions custodian $ALONE holds custodians $LOST_WITH lost, and finds neither decided lost: no other custodian holds them so"
  wait_obj "progress/custodian-$ALONE-holds-lost" 120 "custodian $ALONE to hold custodians $LOST_WITH lost, by its own log"
  wait_obj "progress/custodian-$ALONE-not-decided" 120 "custodian $ALONE to find custodians $LOST_WITH not decided lost"
  wait_obj "progress/custodian-$ALONE-decided-again" 120 "custodian $ALONE to decide again while the primary is silent"
  for i in $LEFT $SPARES; do log "   machine $i: $(cat "$SHARE/progress/custodian-$i.txt" 2>/dev/null)"; done
  say handoff/wrap-up now
  for i in $LEFT $SPARES; do wait_obj "out/custodian-$i/DONE" 60 "machine $i to finish"; done
elif [ "$MODE" = alone ]; then
  log "   act one: custodian 3 alone. It decides and releases its share; its decision runs out its life ($LIFE), and it is a custodian still"
  wait_obj progress/custodian-3-act-one 120 "custodian 3's decision to run out"
  wait_obj progress/standby-act-one 30 "the standby to say what it holds"
  log "   act two: custodian 3 is killed in the middle of a failover and started again, and custodian 2 comes back"
  say handoff/act-two now
  wait_obj progress/custodian-3-killed 120 "custodian 3 to be killed with its decision open, and started again"
  say handoff/back now
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 120 "custodian $i to finish"; done
  say handoff/wrap-up now
elif [ "$MODE" = word ]; then
  log "   custodians $LEFT come back, each with the copy of the outbox it had: generation 1, and the sentinel's word that names it"
  say handoff/back now
  for i in $LEFT; do wait_obj "progress/custodian-$i-back" 30 "custodian $i to be back"; done
  log "   the path to the standby does not carry the sentinel's words: each comes to the standby, is named the later word under the standby's chip, and cannot read it"
  for i in $LEFT; do wait_obj "progress/custodian-$i-unread" 120 "custodian $i to be named a word of the sentinel's and kept from it"; done
  # And each comes again, with the path closed still.
  sleep 6
  for i in $LEFT; do log "   custodian $i could not read the word the standby named: $(cat "$SHARE/progress/custodian-$i-unread" 2>/dev/null)"; done
  say handoff/snapshot now
  wait_obj progress/standby-snapshot 30 "the standby to say what it holds with the path closed"
  log "   the path is opened: it carries the sentinel's words too"
  say handoff/open now
  wait_obj progress/standby-opened 30 "the path to be opened"
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 120 "custodian $i to finish"; done
  say handoff/wrap-up now
else
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 120 "custodian $i to finish"; done
  say handoff/wrap-up now
fi
[ "$MODE" = replace ] || wait_obj out/standby/DONE 60 "the standby to finish"
LEGS="primary custodian-1 custodian-2 custodian-3"
for i in $SPARES; do LEGS="$LEGS custodian-$i"; done
LEGS="$LEGS standby"
[ "$MODE" != replace ] || LEGS="$LEGS standby-c"
[ "$MODE" != replace-stranger ] || LEGS="$LEGS stranger"
if [ -n "$AFAR" ]; then
  say handoff/postman-stop now
  wait_obj out/postman/DONE 30 "the postman to finish"
  LEGS="$LEGS postman"
fi

log "== 8. the record"
{ echo primary=DONE
  for i in 1 2 3 $SPARES; do
    if has "out/custodian-$i/DONE"; then echo "custodian-$i=DONE"; elif has "out/custodian-$i/LOST"; then echo "custodian-$i=LOST"; else echo "custodian-$i=NONE"; fi
  done
  if has out/standby/DONE; then echo standby=DONE; elif has out/standby/LOST; then echo standby=LOST; else echo standby=NONE; fi
  [ "$MODE" != replace ] || echo "standby-c=$(has out/standby-c/DONE && echo DONE || echo NONE)"
  [ "$MODE" != replace-stranger ] || echo "stranger=$(has out/stranger/DONE && echo DONE || echo NONE)"
  [ -z "$AFAR" ] || echo "postman=$(has out/postman/DONE && echo DONE || echo NONE)"; } > "$EVIDENCE/legs.txt"
for leg in $LEGS; do
  mkdir -p "$EVIDENCE/$leg"
  [ ! -f "$SHARE/out/$leg.tgz" ] || tar -C "$EVIDENCE/$leg" -xzf "$SHARE/out/$leg.tgz"
done
echo "$LOST_WITH" > "$EVIDENCE/lost-with-the-primary.txt"
# Every machine put its record as it stood, beside the one it sent once
# done (lib.sh, so_far): its own account and its live logs, what a run on
# servers keeps of a machine still at work when it stops. A custodian in
# another store's is carried by the postman as the rest of its record.
SO_FAR=yes
for leg in $LEGS; do
  f="$SHARE/out/$leg-so-far.tgz"
  if [ ! -f "$f" ] || ! tar -tzf "$f" 2>/dev/null | grep -qx './steps.txt' || ! tar -tzf "$f" 2>/dev/null | grep -q '^\./live/.*\.log$'; then
    log "   FAIL  $leg put no record as it stood, with its own account and its live logs ($leg-so-far.tgz)"; SO_FAR=no
  fi
done
[ "$SO_FAR" = no ] || log "   every machine of the run put its record as it stood, with its own account and its live logs"
if bash "$HERE/check.sh" "$EVIDENCE" && ended && [ "$SO_FAR" = yes ]; then RESULT=PASS; fi
if [ "$RESULT" = PASS ]; then echo "DRY RUN ($MODE): PASS"; else echo "DRY RUN ($MODE): FAIL"; exit 1; fi
