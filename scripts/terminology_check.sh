#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# terminology_check.sh — fails if a name that docs/doctrine/terminology.md
# §4 does not allow stands in the source or the pages. It is sub-check 09
# of the vault-gate workflow.
#
# The preferred words of terminology.md §5 ("rewind" or "regenerate" over
# "restore") are advice, and nothing here reads them.

set -euo pipefail

# The names of docs/doctrine/terminology.md §4, matched as whole words
# (SessionFooNSV does not trip NSV), upper and lower case as written.
#
# The preferred words of §5 are not listed. "restore" and "backup" stand in
# many correct sentences in their ordinary sense, such as "restore a sealed
# genome to a target directory".
declare -a PATTERNS=(
  '\bNSV\b'
  '\bneural_seed\b'
  '\bNeuralSeedVault\b'
  '\bneural_seed_vault\b'
  '\bgenome_vault\b'             # lowercase/underscore form is deprecated
)

# Scope: all files under the repository root, EXCEPT:
#   - scripts/terminology_check.sh (this file, which has the names)
#   - docs/doctrine/terminology.md (the page that lists them)
#   - test/doctrine/*              (tests that hold the names to prove that
#                                   this check finds them)
#   - .git/*
#   - vendor/*
#   - dist/, bin/

FAILED=0

# Build the file list once. A list that could not be made or that names no
# file, and a file that could not be read, fail the check: nothing, or not
# everything, has been checked.
LIST="$(mktemp)"
trap 'rm -f "$LIST"' EXIT
if ! find . -type f \( \
       -name '*.go' -o -name '*.md' -o -name '*.yml' \
    -o -name '*.yaml' -o -name '*.proto' -o -name '*.sh' \
  \) \
  -not -path './.git/*' \
  -not -path './vendor/*' \
  -not -path './dist/*' \
  -not -path './bin/*' \
  -not -path './test/doctrine/*' \
  -not -path './docs/doctrine/terminology.md' \
  -not -name 'terminology_check.sh' \
  -print0 > "$LIST"
then
  echo "terminology_check: FAIL — the files to check could not be listed"
  exit 1
fi

if [ ! -s "$LIST" ]; then
  echo "terminology_check: FAIL — there is no file here to check"
  exit 1
fi

for pat in "${PATTERNS[@]}"; do
  # grep says 1 for no match, and more for a file it could not read.
  if ! MATCHES=$(xargs -0 sh -c 'grep -nE -e "$0" -- /dev/null "$@"; [ $? -le 1 ]' "$pat" < "$LIST"); then
    echo "terminology_check: FAIL — the files could not be read for the pattern: $pat"
    exit 1
  fi
  if [ -n "$MATCHES" ]; then
    echo "terminology_check: deprecated term matched by pattern: $pat"
    echo "$MATCHES" | head -20
    echo
    FAILED=1
  fi
done

if [ "$FAILED" -ne 0 ]; then
  echo "terminology_check: FAIL"
  echo "docs/doctrine/terminology.md §4 lists the names to use and those not to."
  exit 1
fi

echo "terminology_check: PASS"
