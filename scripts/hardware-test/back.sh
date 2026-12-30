# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# How a deployed machine comes back after a restart. Sourced by run.sh of
# gcp-deploy, aws-deploy and azure-deploy, which define log, ssh_vm, WORK and
# EVIDENCE.
#
# A machine that has just restarted can answer SSH once and then be silent for
# a minute. So what an answer said is what is judged, and a reading is asked for
# again while there is no answer.

# back FOLDER EVENT [WORDS]: by the journal of this boot, which stays in FOLDER,
# the services are back by themselves and the worker's session is open. 1: it is
# not; 2: the machine did not answer at all; 3: the journal has WORDS (a pattern)
# in place of a session.
back() {
  local deadline=$(( $(date +%s) + 420 )) journal="$EVIDENCE/$1/journal-this-boot.txt"
  rm -f "$journal"
  while :; do
    if ssh_vm "sudo journalctl -b -u sagvd -u acp-compute --no-pager -o short-iso" > "$WORK/journal" 2>>"$EVIDENCE/ssh.err"; then
      mv "$WORK/journal" "$journal"
      ! grep -q 'sagvd session opened' "$journal" || return 0
      [ -z "${3:-}" ] || ! grep -qE "$3" "$journal" || return 3
    fi
    [ "$(date +%s)" -lt "$deadline" ] || break
    sleep 5
  done
  [ -f "$journal" ] || { log "no ssh in 7 minutes after $2"; return 2; }
  log "in 7 minutes after $2 the worker did not open a session ($1/journal-this-boot.txt)"; return 1
}

# read_vm FILE COMMAND: what COMMAND says on the machine goes to FILE. It is run
# again while SSH does not answer, for three minutes: a reading, not a step.
read_vm() {
  local deadline=$(( $(date +%s) + 180 )) rc
  while :; do
    rc=0; ssh_vm "$2" > "$1" 2>>"$EVIDENCE/ssh.err" || rc=$?
    [ "$rc" = 255 ] && [ "$(date +%s)" -lt "$deadline" ] || return "$rc"
    sleep 5
  done
}
