# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The second a deployment begins in, which names its record. Sourced by
# deploy/{aws,azure,gcp}/deploy.sh, and by the kits that press the button, whose
# machines are named by it too.
#
#   vg_second DIR  takes a second for this run alone: makes DIR/<stamp> and sets
#                  STAMP. Of several that begin at once each has its own; without
#                  it they would write into one record.
vg_second() {
  mkdir -p "$1" || return 1
  while :; do
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir "$1/$STAMP" 2>/dev/null && return 0
    [ -d "$1/$STAMP" ] || { echo "$1/$STAMP cannot be made" >&2; return 1; }
    sleep 1
  done
}
