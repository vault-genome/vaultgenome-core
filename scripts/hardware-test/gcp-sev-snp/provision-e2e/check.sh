#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the provision-e2e kit: one command set up both daemons on a real
# chip, and what it wrote served a job.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../../judge.sh
. "$(dirname "$0")/../../judge.sh"

provisioned() { says steps.txt '^provision exit=0$' && holds 'a["provider"] == "auto" and a["peer_provider"] == "gcp-sev-snp"' provision.json; }
ask "one command, told nothing of the chip, set up both daemons for AMD SEV-SNP and ended well" provisioned
ask "it took AMD's certificates and found them under a root this build pins" says provision.out '^ *AMD .*chain.*, a root this build pins\)$'
ask "the two configurations the daemons were started with are the ones the command wrote, byte for byte" \
  holds 'digest("sagvd.json") == a["configs_sha256"]["sagvd"] and digest("acp-compute.json") == a["configs_sha256"]["acp-compute"]' provision.json sagvd.json acp-compute.json
return_path_host gcp-sev-snp 8
ask "each daemon's measurement is the one the command pinned on the other side, and the session opened on it" \
  holds 'a["tee_measurement_hex"] == c["vault"]["measurement_hex"] and b["tee_measurement_hex"] == c["worker"]["measurement_hex"] and re.search("sagvd session opened.*\"peer_measurement\":\"%s\"" % b["tee_measurement_hex"], d) is not None' sagvd-identity.json acp-compute-identity.json provision.json sagvd.log
ask "a model trained and sealed on the machine was gated over the Return Path: EXACT on its 6 prompts" gated job.json seal.json sagvd.log
ask "the audit log verifies, and holds the release" audit_log 1
ask "the key it verifies under is the one the command kept for the operator" \
  holds 'a == b["vault"]["audit_public_key_pem"] == c["audit_public_key_pem"]' audit-public-key.pem provision.json sagvd-identity.json

verdict "one command set up both daemons on the chip, and a model came back EXACT through what it wrote"
