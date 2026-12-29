#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-e2e kit on Intel TDX: the two daemons verify each
# other's quote, a model comes back EXACT, and nobody without the chip gets in.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"

return_path_host gcp-tdx 7
thieves gcp-tdx
ask "a model trained and sealed on the machine was gated over the Return Path: EXACT on its 6 prompts" gated job.json seal.json sagvd.log
ask "the audit log verifies, and holds the release" audit_log 1
ask "it holds the refusal too, before anyone was let in" \
  holds 'admissions(a) == "deny " * b.count("handshake failed") + "allow"' audit-events.jsonl sagvd.log
ask "Intel's signed documents for this chip are kept, so that its quote can be judged again without us" \
  there pcs-tdx-qe-identity.json pcs-tdx-qe-identity.issuer-chain.pem pcs-tdx-tcb-*.json pcs-tdx-tcb-*.issuer-chain.pem

verdict "two daemons on Intel TDX verified each other, a model came back EXACT, and neither thief got in"
