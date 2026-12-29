#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# mutation.sh [--list | PACKAGE|FILE...]: has go-mutesting change the code of a
# package, or of one file of it, in one small place at a time, and asks the
# package's own tests whether they notice. What stands under a package is not
# asked about: a package made for tests has no tests of its own.
# docs/testing/mutation_testing.md says how to read what comes of it. Without a
# name it asks about everything that is in scripts/mutation_floors.txt, and has
# the share of the changes noticed that stands there. With --list it only says
# what those names are, as the weekly run takes them, which makes a job of each.
#
# Where the tests were asked nothing the run fails, whatever the reason.
# Before there was this script the tool was given an argument that it refuses,
# the pipe behind it hid that, and the weekly run was green over nothing.
#
# The changes are made in the files of the tree, and taken back one by one:
# where a run is broken off, git status shows the one that is left.
set -euo pipefail
cd "$(dirname "$0")/.."

each="${MUTATION_SECONDS:-60}" # what the tests may take over one change
floors=scripts/mutation_floors.txt
if [ "${1:-}" = --list ]; then
  awk '/^[a-z]/ { names = names sep "\"" $1 "\""; sep = "," } END { print "[" names "]" }' "$floors"
  exit 0
fi
command -v go-mutesting > /dev/null || {
  echo "mutation: FAIL: go-mutesting is not installed; .github/workflows/mutation.yml has the line that installs it" >&2
  exit 1
}
[ $# -gt 0 ] || while read -r what _; do set -- "$@" "$what"; done < <(grep '^[a-z]' "$floors")
[ $# -gt 0 ] || { echo "mutation: FAIL: $floors names nothing" >&2; exit 1; }

mkdir -p dist
log=dist/mutation.out table=dist/mutation.txt said=dist/mutation.last
: > "$log"
: > "$table"
wrong=0
for what in "$@"; do
  echo "== $what"
  case "$what" in *.go) tests="./$(dirname "$what")/" code="$what" ;; *) tests="./$what/" code="$tests" ;; esac
  # Tests that fail before anything is changed, or that take so long that the
  # tool would break them off, would have every change counted as noticed. That
  # they pass, and how long they take, is what they say themselves.
  go test -count=1 "$tests" > "$said" 2>&1 || true
  if awk -v each="$each" '$1 == "ok" && $3 * 3 <= each { pass = 1 } END { exit !pass }' "$said"; then
    go-mutesting --exec-timeout="$each" "$code" > "$said" 2>&1 || true
  fi
  cat "$said" >> "$log"
  read -r noticed missed _ <<< "$(sed -n 's/^The mutation score is .* (\([0-9]*\) passed, \([0-9]*\) failed, .*/\1 \2/p' "$said" | tail -n 1) 0 0"
  floor="$(awk -v w="$what" '$1 == w { print $2 }' "$floors")"
  # A line that begins with a file's name and a colon is a compiler's word to
  # GitHub, and stands on the run's page as an error: only a failure has it.
  if [ $((noticed + missed)) = 0 ]; then
    line="$what: FAIL: its tests were asked nothing: $(tail -n 1 "$said")"
  elif [ $((noticed * 100)) -lt $((${floor:-0} * (noticed + missed))) ]; then
    line="$what: FAIL: $noticed of $((noticed + missed)) changes noticed, fewer than $floor %"
  else
    line="$what has $noticed of $((noticed + missed)) changes noticed, $((noticed * 100 / (noticed + missed))) %"
  fi
  echo "$line" | tee -a "$table"
  case "$line" in "$what: FAIL: "*) wrong=$((wrong + 1)) ;; esac
done
rm -f "$said" report.json # the second is the tool's own, left where it runs
[ "$wrong" = 0 ] || { echo "mutation: FAIL: $wrong of $#" >&2; exit 1; }
