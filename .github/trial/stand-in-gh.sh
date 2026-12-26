#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Stands in for gh where the release is made dry (quiet-release.yml of the
# branch trial/console-applications): a release is a directory of this
# machine, and what is uploaded is a name in it. It asks nobody.
set -euo pipefail
kept="$RUNNER_TEMP/release/$3"
case "$1 $2" in
  "release view")
    [ -d "$kept" ] || { echo "release not found" >&2; exit 1; }
    case " $* " in *" --json assets --jq .assets[].name "*) ls "$kept" ;; esac
    ;;
  "release create")
    mkdir -p "$kept"
    echo "dry: release $3 made: ${*:4}"
    ;;
  "release upload")
    [ -s "$4" ] || { echo "no such file: $4" >&2; exit 1; }
    [ ! -e "$kept/$(basename "$4")" ] || { echo "uploaded twice: $4" >&2; exit 1; }
    echo "$4" > "$kept/$(basename "$4")"
    ;;
  *)
    echo "gh $1 $2 is not stood in for" >&2
    exit 1
    ;;
esac
