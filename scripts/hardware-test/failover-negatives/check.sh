#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the failover-negatives kit: seven times the authority must not move the
# model, and once it must set a spoiled generation aside and move the one before it.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

broken_into
# ended <run> <exit code>: the run of the authority ended so
ended() { says standby/steps.txt "^run $1 \(policy serial [0-9]+\): sagvd failover exit=$2;"; }
# held <run> <exit code> <status> <reason>: it released nothing, and its report says why
held() { ended "$1" "$2" && holds "a['status'] == '$3' and not a.get('release') and re.search('$4', a.get('error') or a['decision']['reason']) is not None" "standby/report-$1.json"; }
# stopped <run> <reason>: it ended before any decision, and its log says why
stopped() { ended "$1" 1 && says "standby/failover-$1.log" "sagvd failover: terminated with error.*$2"; }

ask "1. under a policy past its date: declined" held 1 3 declined 'policy serial [0-9]+ expired at'
ask "2. with the newest genome older than the policy allows: declined" held 2 3 declined 'the policy allows at most 1s'
ask "3. with every genome younger than the quarantine: declined" held 3 3 declined 'no genome in the verified chain was sealed by'
ask "4. with the operator's stop in force: no key" held 4 1 failed 'operator stop in force'
ask "5. for a standby that the policy does not name: no key" held 5 1 failed 'releases only to its standby'
before_it() {
  ended 6 0 && holds 'a["status"] == "restored" and a["genome"]["generation"] == a["trigger"]["reported_last"]["generation"] - 1
    and a["restore"]["gate"]["fixtures"] == 16 and a["restore"]["gate"]["level"] in ("EXACT", "EQUIVALENT")
    and re.search("^before: %s\nafter: +([0-9a-f]{64})\n" % a["trigger"]["reported_last"]["bundle_sha256"], b).group(1) in a["set_aside"][0]["reason"]' standby/report-6.json standby/tamper.txt
}
ask "6. with one byte of the newest genome changed: it was set aside, and the one before it came back and passed the gate" before_it
ask "7. a second time under a policy that has moved the model once: refused" stopped 7 'already carried out a failover'
ask "8. under a policy that another key has signed: refused" stopped 8 'signature does not verify under the operator key'
ask "the audit log verifies, and has every answer: three times declined, two keys refused to a chip that had proven itself, and one released, the last" \
  holds 'a["ok"] is True and a["event_count"] == len(b) and re.fullmatch("(declined, ){3}(failover, gcp-sev-snp proven, no key, ){2}failover, gcp-sev-snp proven, key, restored (EXACT|EQUIVALENT)",
    steps(b)) is not None' standby/audit-verify.json standby/audit-events.jsonl

verdict "seven times the authority kept the key and said why, and once it moved the last genome that nobody had touched"
