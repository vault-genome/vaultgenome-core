#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-soak kits: one authority serves its workers for as
# long as the run was to last, every model comes back EXACT, nothing in the
# authority grows with the work, and the audit log of all of it verifies. How fast
# it went is for summarize.py. The kit on Intel TDX is held to the same things;
# VG_FAMILY names its chip (gcp-tdx).
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"
FAMILY="${VG_FAMILY:-gcp-sev-snp}"
MINUTES="$(value steps.txt soak_minutes)" SEGMENT="$(value steps.txt segment_events)" RETAIN="$(value steps.txt retain_seconds)"
[ "$FAMILY" = gcp-tdx ] && SEGMENT=0 RETAIN=0 # the kit on Intel TDX has neither
numbers() { there steps.txt && [[ "$MINUTES $SEGMENT $RETAIN" =~ ^[1-9][0-9]*\ [0-9]+\ [0-9]+$ ]]; }

return_path_host "$FAMILY" 7
ask "the record says what the soak was set to: its minutes, the length of a segment, how long a finished job is kept" numbers
numbers || MINUTES=0 SEGMENT=0 RETAIN=0
ask "every job of the soak succeeded and was gated EXACT, and none was left waiting" \
  holds 'all(j["status"] == "succeeded" and j["level"] == "EXACT" for j in a) and "jobs_done={0} ok={0} exact={0} in_flight_at_end=0 first_error=None".format(len(a) or "none") in b' jobs.csv steps.txt
ask "the authority was watched for the $MINUTES minutes the soak was to last, with no gap" \
  holds "0 < 60 * $MINUTES <= float(a[-1]['t_s']) and all(float(n['t_s']) - float(p['t_s']) < 120 for p, n in zip(a, a[1:]))" snapshots.csv
ask "it refused no worker" holds 'all(float(s["sessions_refused"]) == 0 for s in a)' snapshots.csv
ask "its own memory and its open files did not grow with the work: the most of the last ten minutes is under twice that of the first ten" \
  holds 'all(max(float(s[k]) for s in a[-10:]) < 2 * max(float(s[k]) for s in a[:11]) for k in ("sagvd_rss_anon_kb", "sagvd_fds"))' snapshots.csv
ask "the audit log of the whole soak verifies, and holds one release for each job" \
  holds 'a["ok"] is True and "audit_events=%d\n" % a["event_count"] in b and "  RELEASE_DECIDED=%d\n" % len(c) in b' audit-verify.json audit-kinds.txt jobs.csv

if [ "$SEGMENT" -gt 0 ]; then
  ask "the log was closed into segments as it grew, and they verify as one log" \
    holds 'len(a["segments"]) > 1 and "  AUDIT_SEGMENT_CLOSED=%d\n" % (len(a["segments"]) - 1) in b and a["segments"][-1]["live"] is True' audit-verify.json audit-kinds.txt
  ask "with the oldest segment carried away the log was refused, and the reason says what is missing" \
    holds 'a["ok"] is False and a["starts_after_tip"] == b["segments"][0]["tip"] and "the segments before it are not in" in a["error"]' audit-verify-shipped.json audit-verify.json
  ask "told where that segment ended, the verifier took the rest, up to the same last event" \
    holds 'a["ok"] is True and a["tip"] == b["tip"] and a["segments"] == b["segments"][1:]' audit-verify-from-tip.json audit-verify.json
  ask "one byte added to a segment was found, and the segment named" \
    holds 'a["ok"] is False and re.search(r"returnpath-audit\.[0-9-]+\.db is not the file the chain recorded", a["error"]) is not None' audit-verify-tampered.json
fi
if [ "$RETAIN" -gt 0 ] && [ $((MINUTES * 60)) -gt "$RETAIN" ]; then
  ask "finished jobs left the job store when their $RETAIN seconds were over" holds 'float(a[-1]["jobs_swept"]) > 0' snapshots.csv
fi
if [ "$FAMILY" = gcp-sev-snp ]; then
  ask "started again over that log, the authority opened all of it, to the same last event" \
    holds 'a["events"] == b["event_count"] and a["tip"] == b["tip"]' restart-audit-open.json audit-verify.json
  ask "and its job store: every job that had not expired is there, and finished" \
    holds "a['records'] == a['finished'] > 0 and (a['finished'] == len(b) or 0 < a['retain_finished_seconds'] == $RETAIN)" restart-queue-open.json jobs.csv
fi

verdict "for $MINUTES minutes one authority served its workers, every model came back EXACT, and the log of all of it verifies"
