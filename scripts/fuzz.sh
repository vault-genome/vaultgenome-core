#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs every fuzz target of the tree, one after another, each for FUZZTIME
# (20s unless it is set). FUZZ, a regular expression, chooses among them.
# `go test` runs their seeds only: evidence recorded on real machines, and
# documents of our own. This changes them without end. An input that fails is
# left by go in the package's testdata/fuzz, and is one of its tests from then
# on. An input that is new to it go would first make smaller for a minute: that
# is held to a hundred tries, or a report of some thousand bytes takes the
# whole of the time.
set -euo pipefail
cd "$(dirname "$0")/.."
ran=0
while IFS=: read -r file target; do
  [[ "$target" =~ ${FUZZ:-.} ]] || continue
  echo "== $target ($(dirname "$file"))"
  go test -run '^$' -fuzz "^$target\$" -fuzztime "${FUZZTIME:-20s}" -fuzzminimizetime 100x "./$(dirname "$file")" | grep -v 'elapsed: 0s\|gathering' | tail -n "${FUZZ_LINES:-2}"
  ran=$((ran + 1))
done < <(grep -rHo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*' internal cmd | sed 's/func //' | sort)
echo "$ran fuzz targets ran, each for ${FUZZTIME:-20s}"
[ "$ran" -gt 0 ]
