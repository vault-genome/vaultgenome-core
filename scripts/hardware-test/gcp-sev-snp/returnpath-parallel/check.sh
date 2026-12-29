#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-parallel kits: one authority serves its workers one
# at a time, then all at once, and every model comes back EXACT. The kit on Intel
# TDX is held to the same things; VG_FAMILY names its chip (gcp-tdx).
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"
FAMILY="${VG_FAMILY:-gcp-sev-snp}"
N="$(value steps.txt workers)"; [[ "$N" =~ ^[1-9][0-9]{0,3}$ ]] || N=0

return_path_host "$FAMILY" 7
several() { there steps.txt && [ "$N" -ge 2 ]; }
ask "more than one worker asked the authority for work: $N" several
round() { # round <sessions at once>
  ask "with room for $1 at once the authority served $1 at once, and refused no worker" \
    says steps.txt "^round_max$1: .* peak_sessions_active=$1 .* refused_busy=0 "
  ask "all $((2 * N)) jobs of that round succeeded, each EXACT on the 6 prompts of the model sealed here" \
    holds "a['ok'] is True and len(every) == 1 + 2 * $N and all(exact(j, 6) and j['genome']['payload_sha256'] == a['payload_sha256'] for j in every[1:])" seal.json job-max"$1"-*.json
}
round 1
round "$N"
ask "both rounds are on one audit log, which verifies and holds the $((4 * N)) releases" audit_log $((4 * N))

verdict "one authority served $N workers one at a time and then at once, and every model came back EXACT"
