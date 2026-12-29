#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-rats kit: both daemons leave the word on each other's
# chip to a Verifier of the operator's own, and still decide for themselves.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"

return_path_host gcp-sev-snp 7
ask "the Verifier was given this launch as its reference value, and it is the launch both daemons measured" \
  holds 'a["status"] == "success" and all("launch_measurement=%s\n" % i["tee_measurement_hex"] in b for i in (c, d))' runner/corim-submit.json runner/metadata.txt sagvd-identity.json acp-compute-identity.json
reached() { says steps.txt '^well-known from the guest exit=0$' && holds 'json.loads(a) == b["ear-verification-key"]' verifier-ear.jwk verifier-well-known.json; }
ask "the daemons' machine reached it by name over mutual TLS, and it signs with the key they were given" reached

ask "with the verifiers built in, the model was gated: EXACT on its 6 prompts" gated job-builtin.json seal.json sagvd-builtin.log
delegated() { says sagvd.log '"peer_verifier":"rats https://' && says acp-compute.log '"peer_verifier":"rats https://' && gated job-rats.json seal.json sagvd.log; }
ask "with the Verifier asked on both sides, the model was gated again: EXACT on its 6 prompts" delegated
ask "the audit log keeps the Verifier's signed answer: affirming, under the policy that was asked for" \
  holds '[(v["status"], v["policy_id"], v["ear"].count(".")) for v in [e["payload"].get("peer_detail", {}).get("verifier") for e in a if e["kind"] == "TRUST_EVALUATED"] if v] == [("affirming", "policy:SEVSNP", 2)]' audit-events.jsonl

thieves gcp-sev-snp
ask "an answer under another policy than the one required was refused, though it affirms" turned_away sagvd-policy.log 'appraised under policy .*this side requires '
ask "with no Verifier to ask, nobody was let in" turned_away sagvd-down.log 'verifier_unavailable'
ask "the audit log verifies, and holds the two releases" audit_log 2
ask "it holds every refusal that the authority's own logs tell of, each in its place" \
  holds 'admissions(a) == "allow" + " deny" * b.count("handshake failed") + " allow" + " deny" * (c + d).count("handshake failed")' \
  audit-events.jsonl sagvd.log sagvd-policy.log sagvd-down.log

verdict "a Verifier of the operator's own judged both chips, the model came back EXACT, and each side kept its own rules"
