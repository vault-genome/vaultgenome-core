#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the authority-loss kit: the authority's machine is deleted in the
# middle of a job, and a new one is the same authority and finishes that job. The
# record keeps the lost machine under a/ and the new one under b/.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

ask "the lost machine and the new one took their measurement from the chip they ran on, AMD SEV-SNP" \
  holds 'all(from_chip(i, "gcp-sev-snp") for i in every)' {a,b}/{sagvd,acp-compute}-identity.json
ask "on each of them all 7 key files were sealed to that machine" \
  holds 'all(r["tee"] == "gcp-sev-snp" for r in every) and [len(r["sealed"]) for r in every] == [5, 2, 5, 2]' {a,b}/seal-keys-{sagvd,worker}.json
ask "the new authority signs its verdicts and its audit log with the keys of the lost one" \
  holds 'a["authority_public_key_pem"] == b["authority_public_key_pem"] and a["audit_public_key_pem"] == b["audit_public_key_pem"]' {a,b}/sagvd-identity.json
ask "the recovery ceremony gave it the escrow key of the lost one" \
  holds 'a["public_key_pem"] == b["public_key_pem"] and a["escrow_key"] == b["escrow_key"] and a["source"] == "generated" and b["source"] == "stdin"' a/escrow-provision.json b/escrow-reprovision.json

# In what follows a is the check of the copied log and b the whole log; these are the jobs in the part that was copied.
copied() { echo "{e['request_id'] for e in b[:a['event_count']] if e['kind'] == '$1'}"; }
ACCEPTED="$(copied REQUEST_RECEIVED)" FINISHED="$(copied RELEASE_DECIDED)"
ask "the copy of the lost authority's log verified before anything was added to it, and holds every job it had finished, each EXACT on its 6 prompts" \
  holds "a['ok'] is True and all(exact(j, 6) for j in every[2:]) and {j['request_id'] for j in every[2:]} <= $FINISHED" \
  b/audit-verify-replica.json b/audit-events.jsonl a/job-*[0-9].json
in_the_middle() {
  holds "$ACCEPTED > $FINISHED" b/audit-verify-replica.json b/audit-events.jsonl && return
  holds "$ACCEPTED == $FINISHED" b/audit-verify-replica.json b/audit-events.jsonl && WHERE="the deletion fell between two jobs: run the kit again"
  return 1
}
ask "the machine was lost in the middle of a job: the copy holds one that was accepted and not finished" in_the_middle
ask "the new authority took that job up by itself and released it once: EXACT on its 6 prompts" \
  holds "exact(c, 6) and {c['request_id']} == $ACCEPTED - $FINISHED
    and [e['request_id'] for e in b if e['kind'] == 'RELEASE_DECIDED'].count(c['request_id']) == 1
    and re.search('sagvd job resumed after a restart.*\"request_id\":\"%s\"' % c['request_id'], d) is not None" \
  b/audit-verify-replica.json b/audit-events.jsonl b/job-first-after-loss.json b/sagvd.log
ask "a new job went through it too: EXACT on its 6 prompts" gated b/job-second-after-loss.json a/seal.json
ask "the audit log goes on from the one machine to the other, and all of it verifies" \
  holds 'a["ok"] is True and a["event_count"] == len(b) > c["event_count"]' b/audit-verify.json b/audit-events.jsonl b/audit-verify-replica.json

verdict "the authority lost its machine in the middle of a job, and a new machine was the same authority and finished it"
