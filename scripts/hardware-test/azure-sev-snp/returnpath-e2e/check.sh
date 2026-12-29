#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-e2e kit on Azure: the two daemons verify each
# other's chip and boot, a model comes back EXACT, and no other worker gets in.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"

return_path_host azure-sev-snp 7
ask "the one worker let in had proven this machine's chip and its boot, and the log names both" \
  holds '[(b["tee_measurement_hex"] in p["detail"], p["peer_detail"]["pcr_digest_hex"]) for p in (e["payload"] for e in a if e["kind"] == "TRUST_EVALUATED") if p["outcome"] == "allow"] == [(True, b["vtpm"]["pcr_digest_hex"])]' audit-events.jsonl acp-compute-identity.json
thieves azure-sev-snp
other_boot() {
  turned_away sagvd-otherboot.log 'PCR digest [0-9a-f]{64} is not in the acceptable set' &&
    holds '"PCR digest %s is not in" % b["vtpm"]["pcr_digest_hex"] in a' sagvd-otherboot.log acp-compute-identity.json
}
ask "the same worker, at an authority whose policy names another boot, was refused at the handshake by the boot its vTPM measured" other_boot
ask "a model trained and sealed on the machine was gated over the Return Path: EXACT on its 6 prompts" gated job.json seal.json sagvd.log
ask "the audit log verifies, and holds the release" audit_log 1
ask "it holds the refusal too, before anyone was let in" \
  holds 'admissions(a) == "deny " * b.count("handshake failed") + "allow"' audit-events.jsonl sagvd.log

verdict "two daemons on Azure verified each other's chip and boot, a model came back EXACT, and no other worker got in"
