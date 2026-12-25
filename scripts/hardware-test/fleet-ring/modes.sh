#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit's modes: what each does to the ring, and what it waits
# for, over the run's channel (lib.sh) — the same on a workstation
# (dry-run.sh) and on machines of the clouds (run.sh). What depends on where
# the machines stand the run's script gives as hooks: processor_of,
# degrade_by, degrade, short_of_memory and mend (ring), foreign_server,
# stranger_at_victim and foreign_refused (stranger: of server V, whose
# stranger is server S's machine), cut_off_primary and join_custodians
# (cut), word_of (replace), begin and ready (renew). Sourced by the run's
# script after lib.sh; never run alone.
#
# shellcheck shell=bash

# decided <custodian> <turn>: the custodian decided the move of that turn.
decided() { said "custodian-$1" sagvd "failover decided" "turn=$2"; }
# released <custodian> <turn>: it released its share for that move.
released() { said "custodian-$1" sagvd "this custodian's share released to the standby" "turn=$2"; }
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
live_servers() {
  for i in $SERVERS; do
    case " $IDLE " in *" $i "*) continue ;; esac
    [ -e "$W/server-$i/destroyed" ] || echo "$i"
  done
}
# best_by_board <primary>: the candidate the boards would choose first, and
# so the one a mode makes worse: the first live server of the list on the
# processor the primary seals on — a board counts that above the rest (its
# processor's part, board.go) —, else the first live server of the list.
best_by_board() {
  local i first=""
  for i in $(live_servers); do
    [ "$i" != "$1" ] || continue
    [ -n "$first" ] || first="$i"
    [ "$(processor_of "$i")" != "$(processor_of "$1")" ] || { echo "$i"; return 0; }
  done
  echo "$first"
}

mode_ring() {
  local turn from=1 to candidate how worse i t0 life
  for turn in 0 1 2; do
    step "6.$((turn + 1)) the move of turn $turn, from server $from"
    for i in $(live_servers); do
      [ "$i" = "$from" ] || wait_for 120 "server $i to hold a generation of turn $turn whole" whole_at "$i" "$from" "$turn"
    done
    # The best by the board is made worse (degrade_by): its copy of the
    # primary's chain takes nothing more, until it is behind by more than
    # the rule lets a copy be; or a process holds its machine's memory,
    # until it has less free than the rule asks.
    candidate="$(best_by_board "$from")"
    how="$(degrade_by "$turn")"
    degrade "$how" "$candidate" "$from" "$turn"
    echo "$turn $candidate $how" >> "$EVIDENCE/degraded.txt"
    case "$how" in
      copy)
        worse="whose copy was behind"
        wait_for 300 "every custodian to hold its share of a generation sealed more than the lag after the newest server $candidate holds whole" behind "$candidate" "$from" "$turn"
        ;;
      memory)
        worse="whose machine had less memory free than the rule asks"
        wait_for 120 "server $candidate's machine to have less memory free than the rule asks" short_of_memory "$candidate"
        # A custodian asks each server at a third of the time a statement
        # stays fresh (fresh_seconds, 60 s by default): in that time every
        # board takes one that says how little the machine has free.
        t0=$SECONDS
        while [ $((SECONDS - t0)) -lt 60 ]; do alive || return 1; sleep 1; done
        note "for 60 s every custodian's board asked server $candidate, whose machine has less memory free than the rule asks"
        ;;
    esac
    if [ "$turn" = 2 ]; then
      for i in $(live_servers); do on "server-$i" server.sh hold-gate; done
      note "every server's gate holds a restore at it"
    fi
    destroy "server-$from"
    if [ "$turn" = 2 ]; then
      for i in $CUSTODIANS; do wait_for 120 "custodian $i to decide the move of turn 2" decided "$i" 2; done
      for i in $CUSTODIANS; do wait_for 120 "custodian $i to release its share of turn 2" released "$i" 2; done
      press stop 2 "the operator's stop in the middle of the third move"
      for i in $CUSTODIANS; do wait_for 120 "custodian $i to close its decision of turn 2 under the stop of serial 2" closed_under "$i" 2 2; done
      wait_for 60 "the operator's screen to say that everything is stopped" shows stopped "$from"
      for i in $(live_servers); do on "server-$i" server.sh let-gate-go; done
      note "every server's gate is let go: what stood at it goes through, under the stop"
      # Long enough for a restore and its record on the run's machines.
      t0=$SECONDS
      while [ $((SECONDS - t0)) -lt $((20 * TEMPO)) ]; do
        if moved_by_all 2 "$from" > /dev/null; then note "FAILED: the move of turn 2 was recorded under the operator's stop"; return 1; fi
        # Nothing moved says nothing of a custodian whose daemon ended.
        alive || return 1
        sleep 1
      done
      note "for $((20 * TEMPO)) s under the stop no custodian recorded the move of turn 2"
      press resume 3 "the lift of the operator's stop"
      # A server that restored under the stop is not confirmed, and holds the
      # key until the decision the stop closed ends its life — 15 min by
      # default —, then destroys it; after the lift the trigger is decided
      # anew, and no share is released while that server may hold one
      # (ADR 0045, decision 7; ADR 0044, decision 5).
      note "the move of turn 2 is decided anew once the decisions the stop closed have run out their life (15 min by default)"
      # The wait is that life, which no machine's pace changes, and a move's
      # own wait after it.
      life=$((900 + 360 * TEMPO))
      TEMPO=1 wait_for "$life" "every custodian to record the move of turn 2, decided anew after the lift" moved_by_all 2 "$from"
    fi
    wait_for 300 "every custodian to record the move of turn $turn" moved_by_all "$turn" "$from"
    to="$(moved_by_all "$turn" "$from")"
    echo "$turn $from $to" >> "$EVIDENCE/moves.txt"
    note "the move of turn $turn: from server $from to server $to"
    on_screen "$to"
    [ "$to" != "$candidate" ] || { note "FAILED: the move went to server $candidate, $worse"; return 1; }
    mend "$how" "$candidate" "$from" "$turn"
    wait_for 180 "every custodian to hold its share of a generation server $to sealed in turn $((turn + 1))" held_by_all "$to" $((turn + 1))
    from="$to"
  done
}
mode_stale() {
  local from=1 candidate=2 to
  step "6. the first server of the list after the primary falls behind: server $candidate"
  for i in $(live_servers); do [ "$i" = "$from" ] || wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" "$from" 0; done
  on "server-$candidate" server.sh stop-copies "$(sentinel_of "$from")-p1-t0"
  echo "0 $candidate copy" >> "$EVIDENCE/degraded.txt"
  wait_for 300 "every custodian to hold its share of a generation sealed more than the lag after the newest server $candidate holds whole" behind "$candidate" "$from" 0
  destroy "server-$from"
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 "$from"
  to="$(moved_by_all 0 "$from")"
  echo "0 $from $to" >> "$EVIDENCE/moves.txt"
  on_screen "$to"
  on "server-$candidate" server.sh mend-copies "$(sentinel_of "$from")-p1-t0"
}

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
  on_screen "$to"
}

# --- stranger --------------------------------------------------------------------------------------------------------
# Server V is provisioned, named by the policy, and never started (IDLE=V);
# the run's hooks make the foreign chip and the stranger — server S's
# machine at V's address — (foreign_server, stranger_at_victim), and say
# whether the foreign chip refused (foreign_refused).
# What answers there is turned away for what it is — by its certificate, by
# its own refusal of a question to another server, or by the chip the policy
# pins —, and not for want of an answer.
turned_away() { local m; for m in $SET; do said "$m" sagvd "a fleet server gave this custodian no statement it takes" "server=$1" "reason~failed to verify certificate|attestation_denied|pins" || return 1; done; }
mode_stranger() {
  local to
  step "6. a stranger at an address of the list: another chip refuses to be server $V; server $S's machine answers at server $V's address"
  echo "$V $S" > "$EVIDENCE/stranger.txt"
  foreign_server
  wait_for 60 "an acp-bootstrap on another chip, given server $V's home, to refuse to start as it" foreign_refused
  stranger_at_victim
  wait_for 120 "every custodian to turn away what answers at server $V's address" turned_away "$V"
  for i in $(live_servers); do [ "$i" = 1 ] || wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  destroy server-1
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  on_screen "$to"
  [ "$to" != "$V" ] || { note "FAILED: the move went to server $V's address, where server $S's machine answers"; return 1; }
}

# --- stop and lift ---------------------------------------------------------------------------------------------------
the_model_stopped() { said server-1 acp-bootstrap "the model stops: each process is asked, and killed after the grace"; }
the_model_again() { said server-1 acp-bootstrap "the model starts again: the sentinel goes on, and holds the custodians' words"; }
nobody_decided() { local m; for m in $SET; do ! said "$m" sagvd "failover decided" || return 1; done; }
mode_stop() {
  step "6. the operator's stop before an alarm: the model stands; the primary destroyed under it, and nothing moves"
  press stop 2 "the operator's stop before an alarm"
  wait_for 60 "server 1's sentinel to halt under the operator's stop" halted 1 0 operator
  wait_for 60 "server 1's hand to stop the model" the_model_stopped
  wait_for 60 "the operator's screen to say that everything is stopped" shows stopped 1
  destroy server-1
  # Long enough for the move to be made without the stop — the primary
  # held lost, the decision, the restore — on the run's machines.
  stands 0 $((60 * TEMPO))
  nobody_decided || { note "FAILED: a custodian decided a move under the operator's stop"; return 1; }
  note "under the operator's stop, with the primary destroyed, no custodian decided anything for $((60 * TEMPO)) s"
  shows stopped 1 || { note "FAILED: the operator's screen does not say that everything is stopped"; return 1; }
}
mode_lift() {
  step "6. the operator's stop, and its lift: the primary goes on in the same turn, and nothing has moved"
  press stop 2 "the operator's stop"
  wait_for 60 "server 1's sentinel to halt under the operator's stop" halted 1 0 operator
  wait_for 60 "server 1's hand to stop the model" the_model_stopped
  wait_for 60 "the operator's screen to say that everything is stopped" shows stopped 1
  press resume 3 "the lift of the operator's stop"
  wait_for 60 "server 1's sentinel to go on in turn 0" going_on 1 0
  wait_for 60 "server 1's hand to start the model again" the_model_again
  on_screen 1
  nobody_decided || { note "FAILED: a custodian decided a move under no alarm"; return 1; }
  note "at the lift server 1 went on in turn 0, and no custodian decided anything"
}
# stands <turn> <seconds>: for that long, by the clock, no custodian records
# the move of the turn.
stands() {
  local t0=$SECONDS m
  while [ $((SECONDS - t0)) -lt "$2" ]; do
    for m in $SET; do
      if move_of "$m" "$1" > /dev/null 2>&1; then note "FAILED: $m recorded the move of turn $1"; return 1; fi
    done
    # Nothing moved says nothing of a custodian whose daemon ended.
    alive || return 1
    sleep 1
  done
}

# --- cut -------------------------------------------------------------------------------------------------------------
# The run's hooks cut server 1 off from the custodians, and join the
# custodians again (cut_off_primary, join_custodians).
mode_cut() {
  local to
  step "6. the primary cut off from its custodians: it stops by itself before any of them decides"
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  cut_off_primary
  wait_for 120 "server 1's sentinel to halt, its custodians not heard" halted 1 0 not_heard
  heartbeat 1 0 'd["at"]' > "$EVIDENCE/cut-halted-at.txt"
  for m in $SET; do wait_for 120 "$m to decide the move of turn 0" said "$m" sagvd "failover decided" turn=0; done
  join_custodians
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  on_screen "$to"
}

# --- replace ---------------------------------------------------------------------------------------------------------
# The policy names the machine of the reserve and holds a custodian lost after LOST_AFTER without an answer.
words_in_force() {
  local place=0 m seen=""
  for m in "$@"; do
    place=$((place + 1))
    word_of "$m" > "$W/word-$m.json" 2>/dev/null || return 1
    python3 - "$W/word-$m.json" "$place" <<'PY' || return 1
import json, sys
w = json.load(open(sys.argv[1]))
sys.exit(0 if w.get("index") == int(sys.argv[2]) and w.get("in_force") else 1)
PY
    seen="$seen $(json "$W/word-$m.json" 'd["in_force"]')"
  done
  [ "$(echo "$seen" | tr ' ' '\n' | sed '/^$/d' | sort -u | wc -l | tr -d ' ')" = 1 ]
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
  wait_for 300 "the replacement to stand for custodians 1 and 2 and the machine of the reserve in place 3" words_in_force custodian-1 custodian-2 reserve-1
  wait_for 180 "server 1's sentinel to deal to the set the replacement left, each of it holding its share" dealt_to_the_set
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  destroy server-1
  wait_for 300 "every machine of the set to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  on_screen "$to"
  said reserve-1 sagvd "this custodian's share released to the standby" turn=0 || { note "FAILED: the machine of the reserve released no share of the move"; return 1; }
  note "the machine of the reserve, in place 3, released its share of the move of turn 0"
}

# --- renew -----------------------------------------------------------------------------------------------------------
# The operator's next policy, brought while the model works (ADR 0044, "The operator's next policy"): it goes on with the
# ring in the turn it is in, and a machine goes over to it by a start of its daemon, one machine after another.
#
# over <machine>: the policy stands in the machine's home, its daemon ends, asked, and is started again.
over() {
  put "$1" "$OP/policy-2.json" policy.json
  stop_machine "$1"
  begin "$1"
  rm -f "$W/$1/stopped"
  note "$1 was started again, under the policy of serial 2"
}
# goes_by_the_next <machine>: it says that it goes by the policy of serial 2.
goes_by_the_next() {
  case "$1" in
    server-*) said "$1" acp-bootstrap "acp-bootstrap ready: a server of a fleet" "custody~failover policy serial 2" ;;
    *) said "$1" sagvd "this custodian's word" policy_serial=2 ;;
  esac
}
# sealed_under_the_next: server 1's sentinel sealed a generation of turn 0 under the policy of serial 2, and every
# custodian holds its share of it, or of a later one.
sealed_under_the_next() {
  python3 - "$(outbox 1 0)" <<'PY'
import glob, json, sys
try:
    held = [h.get("held") for h in json.load(open(sys.argv[1] + "/heartbeat.json"))["custody"]["holders"]]
    records = [json.load(open(p)) for p in glob.glob(sys.argv[1] + "/gen-*.seal.json")]
except (OSError, ValueError, KeyError, TypeError):
    sys.exit(1)
under = [r["generation"] for r in records if (r.get("custody") or {}).get("policy_serial") == 2]
sys.exit(0 if len(held) == 3 and None not in held and under and min(held) >= min(under) else 1)
PY
}
# spent <custodian> <generation>: under the policy of serial 2 it destroyed the key of a share of a generation up to
# that one.
spent() {
  python3 - "$W/custodian-$1/live/sagvd.log" "$2" <<'PY'
import json, sys
for raw in open(sys.argv[1], errors="replace"):
    try:
        line = json.loads(raw)
    except ValueError:
        continue
    if line.get("msg") == "this custodian destroyed a key" and line.get("policy_serial") == 2 \
            and min(line.get("generations") or [1 << 32]) <= int(sys.argv[2]):
        sys.exit(0)
sys.exit(1)
PY
}
# started_again: server 1's hand started the model a second time.
started_again() { [ "$(count "the model starts: the sentinel holds the custodians" "$W/server-1/live/acp-bootstrap.log")" -ge 2 ]; }
mode_renew() {
  local i last to
  step "6.1 the operator's next policy: it goes on with the ring in turn 0, on server 1"
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" next "the fleet-ring kit: the next policy of a ring that runs" 0 1
  last="$(for f in "$(outbox 1 0)"/gen-*.seal.json; do json "$f" 'd["generation"]'; done | sort -n | tail -1)"
  echo "$last" > "$EVIDENCE/renewed-after.txt"
  note "the policy of serial 2 is signed; server 1 sealed generation $last of turn 0 last"

  step "6.2 every machine is started again under it: server 2; custodian 1; custodian 2, and at once after it server 1 and custodian 3; servers 3, 4 and 5"
  over server-2
  wait_for 60 "server 2 to go by the policy of serial 2" goes_by_the_next server-2
  over custodian-1
  wait_for 60 "custodian 1 to go by the policy of serial 2" goes_by_the_next custodian-1
  # Server 1 holds two custodians' words while the third is away: from the
  # start of custodian 2 on they are the words of the next policy, and its
  # own lease ends without them.
  over custodian-2
  over server-1
  over custodian-3
  for i in custodian-2 server-1 custodian-3; do wait_for 60 "$i to go by the policy of serial 2" goes_by_the_next "$i"; done
  wait_for 60 "server 1's hand to start the model again" started_again
  for i in 3 4 5; do
    over "server-$i"
    wait_for 60 "server $i to go by the policy of serial 2" goes_by_the_next "server-$i"
  done
  open_next
  on_screen 1
  nobody_decided || { note "FAILED: a custodian decided a move while the policy was brought"; return 1; }
  note "every machine goes by the policy of serial 2, server 1 is the primary of turn 0 still, and no custodian decided anything"
  wait_for 180 "every custodian to hold its share of a generation sealed under the policy of serial 2" sealed_under_the_next
  for i in $CUSTODIANS; do wait_for 300 "custodian $i to destroy, under the policy of serial 2, a key it took under the one before" spent "$i" "$last"; done

  step "6.3 the primary destroyed: the ring moves under the policy of serial 2, in turn 0"
  for i in 2 3 4 5; do wait_for 120 "server $i to hold a generation of turn 0 whole" whole_at "$i" 1 0; done
  destroy server-1
  wait_for 300 "every custodian to record the move of turn 0" moved_by_all 0 1
  to="$(moved_by_all 0 1)"
  echo "0 1 $to" >> "$EVIDENCE/moves.txt"
  on_screen "$to"
  wait_for 180 "every custodian to hold its share of a generation server $to sealed in turn 1" held_by_all "$to" 1
}
