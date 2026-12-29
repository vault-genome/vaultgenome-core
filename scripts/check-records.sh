#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# check-records.sh — fails if a file of the tree names an account of the
# workstation a hardware run was made from, or of the person at it, as
# scripts/hardware-test/redact-record.py tells one by its form: a macOS home
# (/Users/<name>/...), a session's temporary folder, which carries the
# account's number and name (.../scratchpad, -Users-<name>-...), a user that
# a machine's guest agent made for a key or updated the keys of, the owner a
# macOS `ls -l` names; or the address on the internet that a run was made
# from (ssh_from=, ssh from, runner_ip=). The records of the kits' runs are
# read by others; what one names is redacted with that tool before the record
# is committed (redact-record.py PATH...), and the kits keep a console
# through it.
#
# Scope: every file under the directory it is run in, but source code — a
# test of code may set a home of its own —, .git (the folder, or the file
# of a worktree that points to it), vendor, dist, bin, and
# test/doctrine, whose meta-tests plant the forms to prove this catches
# them. The doctrine tests hold the tree to it
# (TestRecords_TheTreeNamesNoAccountOfAWorkstation).
set -euo pipefail

TOOL="$(cd "$(dirname "$0")" && pwd)/hardware-test/redact-record.py"

# A list that could not be made, or that names no file, fails the check:
# nothing was read.
LIST="$(mktemp)"
trap 'rm -f "$LIST"' EXIT
if ! find . -type f \
  -not -path './.git/*' -not -name '.git' -not -path './vendor/*' -not -path './dist/*' -not -path './bin/*' \
  -not -path './test/doctrine/*' \
  -not -name '*.go' -not -name '*.py' -not -name '*.sh' -not -name '*.ts' -not -name '*.js' \
  -not -name '*.mjs' -not -name '*.cjs' -not -name '*.rs' -not -name '*.c' -not -name '*.h' \
  -print0 > "$LIST"
then
  echo "check-records: FAIL — the files to read could not be listed"
  exit 1
fi

if [ ! -s "$LIST" ]; then
  echo "check-records: FAIL — there is no file here to read"
  exit 1
fi

# The tool says each file it would change, and fails when there is one;
# xargs may run it more than once, so what it said is what counts. One that
# failed and named no file did not read them all.
READ=0
NAMED="$(xargs -0 python3 "$TOOL" --check < "$LIST")" || READ=$?
if [ -n "$NAMED" ]; then
  echo "check-records: FAIL — files that name an account of a workstation or of the person at it, or its address (redact them with scripts/hardware-test/redact-record.py):"
  printf '%s\n' "$NAMED" | sed 's/^/  /'
  exit 1
fi
if [ "$READ" -ne 0 ]; then
  echo "check-records: FAIL — the files could not all be read"
  exit 1
fi
echo "check-records: PASS ($(tr -cd '\0' < "$LIST" | wc -c | tr -d ' ') files read)"
