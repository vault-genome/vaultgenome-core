#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit's runner: what it does to the run's machines, through
# one channel, and how it reads what they say. Sourced by dry-run.sh — and
# by run.sh on machines of the clouds —, never run alone.
#
# The ring moves the model by itself: each server copies the chains of the
# others, the custodians choose a server and give their words, the hand of
# a server runs the model while its sentinel holds them. The kit carries no
# copy and no word. It makes the machines, signs the operator's policy, has
# the operator watch the ring and stop it at their console (vgconsole), does
# to a machine what a mode does — destroys it, holds it still, takes what it
# writes, cuts it off — and reads the public records each machine leaves: a
# sentinel's heartbeat and its seal records, a custodian's report, the lines
# of a daemon's log.
#
# The caller sets W (the run's directory), KIT (this directory), BIN (the
# programs the run is made of), OP (the operator's directory), EVIDENCE
# (the record) and MODE.
#
# shellcheck shell=bash
# shellcheck disable=SC2034  # the lists below are read by dry-run.sh, which sources this file

# --- what a run says ------------------------------------------------------------------------------------------------

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
# step: a step of the run, on the console and in the record's steps.txt.
step() { log "== $*"; echo "$(date -u +%FT%TZ) $*" >> "$EVIDENCE/steps.txt"; }
note() { echo "$(date -u +%FT%TZ)   $*" >> "$EVIDENCE/steps.txt"; }
# json <file> <expression over d>: one value of a JSON file.
json() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }
# count <text> <file>: how many lines of the file hold the text; 0 when none,
# or when there is no file.
count() { [ -f "$2" ] || { echo 0; return 0; }; awk -v s="$1" 'index($0, s) { n++ } END { print n + 0 }' "$2"; }

# --- the machines ---------------------------------------------------------------------------------------------------
#
# The page's fleet (stage 4, §7): five servers — the ring starts on server 1 —
# and three custodians in three clouds, and a machine of the reserve for
# `replace`. A place is named as its cloud and region name it.

place_of() {
  case "$1" in
    server-1 | custodian-1) echo gcp-europe-west4 ;;
    server-2 | custodian-2) echo aws-us-east-2 ;;
    server-3 | custodian-3) echo azure-westeurope ;;
    server-4) echo gcp-us-central1 ;;
    server-5 | reserve-1) echo gcp-europe-west3 ;;
    *) echo "lib.sh: no place for $1" >&2; return 1 ;;
  esac
}
SERVERS="1 2 3 4 5"
CUSTODIANS="1 2 3"
# SET: the machines of the custodians' set, in its places — the policy's
# own; after a re-dealing, the set it left (replace).
SET="custodian-1 custodian-2 custodian-3"

# --- the channel ----------------------------------------------------------------------------------------------------
#
# A machine of a dry run is a directory of this workstation, $W/<name>, and
# the process groups it leads; its environment is $W/<name>/env. On machines
# of the clouds (run.sh) the same four verbs go over each cloud's own channel.

# on <machine> <role script> <command> [args...]: runs the machine's role
# script there, as the machine.
on() {
  local m="$1" script="$2"; shift 2
  # shellcheck source=/dev/null  # each machine's own environment
  ( set -a; . "$W/$m/env"; set +a; cd "$W/$m" && bash "$KIT/$script" "$@" )
}
# put <machine> <file> <name>: the file comes to be at name in the
# machine's home whole — written beside it and renamed into place.
put() {
  local tmp
  tmp="$W/$1/.$(basename "$3").part.$$"
  mkdir -p "$(dirname "$W/$1/$3")" && cp "$2" "$tmp" && mv -f "$tmp" "$W/$1/$3"
}
# get <machine> <name> <file>: the machine's file at name, copied to file;
# false while it has none.
get() { [ -f "$W/$1/$2" ] && cp "$W/$1/$2" "$3"; }
# at <machine> <name>: where a file of the machine is read in place — a dry
# run's machines are directories of this workstation.
at() { echo "$W/$1/$2"; }

# A daemon of a machine leads a process group of its own; what it starts —
# the model a server's hand runs is a group of its own too — names the
# machine's directory in its command line.
LEADS='import os, sys; os.setpgid(0, 0); os.execvp(sys.argv[1], sys.argv[1:])'
# start <machine> <daemon> <command> [args...]: the daemon, in the machine's
# environment and home: its log (stderr) in live/<daemon>.log, what it prints
# (stdout) in live/<daemon>.out, each after what it said before, should it
# be started again. start_here, alive_here and stop_here are of a machine of
# this workstation: every one in a dry run, and in every run the operator's.
start() { start_here "$@"; }
start_here() {
  local m="$1" d="$2"; shift 2
  mkdir -p "$W/$m/live" "$W/pids"
  # shellcheck source=/dev/null  # each machine's own environment
  ( set -a; . "$W/$m/env"; set +a; cd "$W/$m" && exec python3 -c "$LEADS" "$@" ) >> "$W/$m/live/$d.out" 2>> "$W/$m/live/$d.log" < /dev/null &
  echo $! > "$W/pids/$m@$d.pid"
}
# processes <machine>: every process of the machine — of the groups its
# daemons lead, and those that name its directory.
processes() {
  local f
  { for f in "$W/pids/$1"@*.pid; do [ -f "$f" ] && pgrep -g "$(cat "$f")"; done
    pgrep -f "$W/$1/"; } 2>/dev/null | sort -u
  return 0
}
# signal <machine> <signal>: to every process of the machine.
signal() { local p; for p in $(processes "$1"); do kill "-$2" "$p" 2>/dev/null || true; done; }
# destroy <machine>: the machine is gone as a destroyed machine is — it
# stands where it is and says nothing more (SIGSTOP), so that what asks it
# waits and hears nothing. Stopped with SIGTERM a server's sentinel would say
# that it stopped; killed, its model would outlive it. It is let go only
# when the run ends.
destroy() { signal "$1" STOP; touch "$W/$1/destroyed"; note "$1 destroyed: every process of it stands still (SIGSTOP)"; }
# hold <machine> / let_go <machine>: the machine stands still for a time, and
# goes on.
hold() { signal "$1" STOP; note "$1 held still"; }
let_go() { signal "$1" CONT; note "$1 let go"; }
# stop_machine <machine>: its daemons end, asked (SIGTERM), and then not.
stop_machine() { stop_here "$@"; }
stop_here() {
  local f n=0
  touch "$W/$1/stopped"
  for f in "$W/pids/$1"@*.pid; do [ -f "$f" ] && { kill -TERM -- "-$(cat "$f")" 2>/dev/null || true; }; done
  while [ -n "$(processes "$1")" ] && [ "$n" -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
  signal "$1" KILL
}

# --- the operator's -------------------------------------------------------------------------------------------------

# anchors servers|all: the ring's anchors, by what its servers — or all its
# machines — printed of themselves (anchors.py), in OP/anchors.json; with,
# for a machine of a real chip, its chip's product and what its vTPM
# measured of the boot.
anchors() {
  local m f dirs=()
  for m in $(for i in $SERVERS; do echo "server-$i"; done) $([ "$1" = servers ] || holders); do
    mkdir -p "$OP/machines/$m" && cp "$OP/identity-$m.json" "$OP/machines/$m/identity.json"
    for f in product boot.json; do get "$m" "$f" "$OP/machines/$m/$f" 2> /dev/null || true; done
    dirs+=("$OP/machines/$m")
  done
  python3 "$KIT/anchors.py" "$OP/anchors.json" "${dirs[@]}"
}

# --- the operator's console -----------------------------------------------------------------------------------------
#
# The operator watches the ring as a person does (ADR 0046): at the console,
# vgconsole, on their own computer, this one, which asks every machine that
# keeps the fleet's keys, over the network, and is asked by nobody else.
# Their computer is a machine of the run too, named operator, its home OP.
# screen.py stands in the place of the page a browser draws: what the console
# says goes in the record as it says it, and the stops of a mode are its
# button.

# SCREEN: what the operator's screen said, in the record.
SCREEN="$EVIDENCE/operator/screen.jsonl"
# open_console: the operator opens the pass of the fleet at the console, and
# watches from here on. The caller wrote where each machine answers a person
# in OP/consoles.txt (operator.sh, pass).
open_console() {
  mkdir -p "$EVIDENCE/operator"
  touch "$OP/env"
  OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" pass
  start_here operator vgconsole "$BIN/vgconsole" --data-dir "$OP/console" --no-open "$OP/fleet.vgpass"
  wait_for 30 "the operator's console to answer on this computer" test -s "$OP/console/running.url"
  start_here operator screen python3 "$KIT/screen.py" watch "$OP/console" "$SCREEN"
}
# open_next: the operator makes the pass of the policy of serial 2, and opens
# it at the console that runs: another start of the program gives it the pass
# and ends.
open_next() {
  OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" pass policy-2.json fleet-2.vgpass
  "$BIN/vgconsole" --data-dir "$OP/console" --no-open "$OP/fleet-2.vgpass" > /dev/null 2>&1 || { note "FAILED: the console did not take the pass of the policy of serial 2"; return 1; }
  note "the operator opened the pass of the policy of serial 2 at the console"
}
# close_console: the operator leaves, a moment after the run's last step: the
# console asks the machines once a second, and its last word is to be of all
# that step waited for. Every stop list signed at the console stays with the
# operator's files.
close_console() {
  sleep 5
  stop_here operator
  python3 "$KIT/screen.py" lists "$OP/console" "$OP"
}
# shows <state> [server]: the operator's screen says so now: the fleet in that
# state, and the model on that server.
shows() { python3 "$KIT/screen.py" says "$SCREEN" "$@"; }
# on_screen <server>: the operator's screen comes to say that the model runs
# there.
on_screen() { wait_for 60 "the operator's screen to say that the model runs on server $1" shows running "$1"; }
# press stop|resume <serial> <what for>: the operator presses the button. The
# console signs the stop of everything, or its lift, and carries it to every
# machine that keeps the fleet's keys; it is to be the list of that serial.
press() {
  note "the operator presses $1 at the console: $3"
  python3 "$KIT/screen.py" press "$OP/console" "$SCREEN" "$1" || { note "FAILED: the console did not take the operator's $1"; return 1; }
  note "the console signed the stop list, which is to be of serial $2"
}

# --- waiting --------------------------------------------------------------------------------------------------------

# alive: every daemon of the run runs still, but those of a machine the run
# stopped, or expects to end by itself. One that ended fails the run at
# once, with the end of its log.
alive() { alive_here; }
alive_here() {
  local f base m d
  for f in "$W"/pids/*.pid; do
    [ -f "$f" ] || continue
    base="$(basename "$f" .pid)" m="${base%@*}" d="${base#*@}"
    [ ! -e "$W/$m/stopped" ] || continue
    kill -0 "$(cat "$f")" 2>/dev/null && continue
    note "FAILED: the $d of $m ended"
    log "FAILED: the $d of $m ended; the end of its log:"
    tail -5 "$W/$m/live/$d.log" | cut -c1-400
    return 1
  done
}
# wait_for <seconds> <what is waited for> <command> [args...]: until the
# command holds, looking once a second; the run fails, saying what it waited
# for, when it does not within the time, or when a daemon of it ended. The
# time is a workstation's, times the run's TEMPO — on machines a generation
# takes minutes, where a dry run's takes seconds —, and the clock's: on
# machines a look itself can take seconds.
wait_for() {
  local s=$(( $1 * ${TEMPO:-1} )) what="$2" t0=$SECONDS; shift 2
  until "$@" > /dev/null; do
    alive || return 1
    if [ $((SECONDS - t0)) -ge "$s" ]; then note "FAILED: not within ${s}s: $what"; log "FAILED: not within ${s}s: $what"; return 1; fi
    sleep 1
  done
  note "within $((SECONDS - t0))s: $what"
}

# --- the public records ---------------------------------------------------------------------------------------------

# sentinel_of <server>: the key ID of the server's sentinel, as each of its
# records names it.
sentinel_of() { json "$OP/identity-server-$1.json" 'd["sentinel"]'; }
# outbox <server> <turn>: the outbox the server's sentinel keeps when the
# server is the primary of that turn, as the server keeps it.
outbox() { at "server-$1" "chains/$(sentinel_of "$1")-p1-t$2"; }
# copy_of <server> <of server> <turn>: the server's copy of another's outbox
# of that turn.
copy_of() { at "server-$1" "chains/$(sentinel_of "$2")-p1-t$3"; }
# heartbeat <server> <turn> <expression over d>: what the server's sentinel
# last said of that turn; nothing before it said one.
heartbeat() {
  local f; f="$(outbox "$1" "$2")/heartbeat.json"
  [ -f "$f" ] && json "$f" "$3"
}
# held_by_all <server> <turn>: every custodian holds its share of a
# generation that sentinel sealed, as its heartbeat says.
held_by_all() {
  [ "$(heartbeat "$1" "$2" 'd.get("custody") and len(d["custody"]["holders"]) == 3 and all(h.get("held") is not None for h in d["custody"]["holders"])' 2>/dev/null)" = True ]
}
# halted <server> <turn> <reason>: its sentinel halted, its heartbeat says,
# for that reason.
halted() { [ "$(heartbeat "$1" "$2" '(d.get("halt") or {}).get("reason", "")' 2>/dev/null)" = "$3" ]; }
# going_on <server> <turn>: its sentinel speaks, halted for no reason.
going_on() { [ "$(heartbeat "$1" "$2" 'd.get("halt") is None' 2>/dev/null)" = True ]; }
# whole_at <server> <of server> <turn>: the server holds a generation the
# primary of that turn sealed whole, in its copy.
whole_at() { ls "$(copy_of "$1" "$2" "$3")"/gen-*.genome > /dev/null 2>&1; }
# newest_sealed <dir>: when the newest generation dir holds whole was
# sealed, in seconds since the epoch, as the record beside its bundle says.
newest_sealed() {
  python3 - "$1" <<'PY'
import calendar, glob, json, os, sys, time
for bundle in sorted(glob.glob(os.path.join(sys.argv[1], "gen-*.genome")), reverse=True):
    try:
        at = json.load(open(bundle[: -len(".genome")] + ".seal.json"))["sealed_at"]
    except (OSError, ValueError, KeyError):
        continue
    print(calendar.timegm(time.strptime(at[:19], "%Y-%m-%dT%H:%M:%S")))
    break
PY
}
# said <machine> <daemon> <message> [field=value|field~words...]: the daemon
# of the machine said the message, in a line of its JSON log whose fields are
# those, or hold one of the words, which stand with | between them.
said() {
  python3 - "$W/$1/live/$2.log" "$3" "${@:4}" <<'PY'
import json, re, sys
path, msg, fields = sys.argv[1], sys.argv[2], [re.fullmatch(r"(\w+)([=~])(.*)", f).groups() for f in sys.argv[3:]]
def fits(line, name, how, want):
    value = str(line.get(name))
    return value == want if how == "=" else any(w in value for w in want.split("|"))
try:
    lines = open(path).read().splitlines()
except OSError:
    sys.exit(1)
for raw in lines:
    try:
        line = json.loads(raw)
    except ValueError:
        continue
    if isinstance(line, dict) and line.get("msg") == msg and all(fits(line, *f) for f in fields):
        sys.exit(0)
sys.exit(1)
PY
}
# move_of <machine> <turn>: the servers the report of that machine of the
# set says the ring's move of that turn went from and to; nothing before it
# records it.
move_of() {
  local f; f="$(at "$1" report.json)"
  [ -f "$f" ] && python3 - "$f" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ring, turn = d.get("ring") or {}, int(sys.argv[2])
move = [m for m in ring.get("moves") or [] if m["turn"] == turn]
if ring.get("turn", 0) <= turn or len(move) != 1:
    sys.exit(1)
print(move[0]["from"], move[0]["to"])
PY
}
# moved_by_all <turn> <from>: every machine of the set records the move of
# that turn from that server, each to the same one; the server it went to
# is printed.
moved_by_all() {
  local m to="" got
  for m in $SET; do
    got="$(move_of "$m" "$1" 2>/dev/null)" || return 1
    [ "${got% *}" = "$2" ] || return 1
    [ -z "$to" ] || [ "$to" = "${got#* }" ] || return 1
    to="${got#* }"
  done
  echo "$to"
}
