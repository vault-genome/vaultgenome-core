#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the gcp-failover kit: a primary is broken into and its model goes on on
# the standby; a thief with the primary's keys, on another chip, gets nothing.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

broken_into
ask "the recovery ceremony gave the authority its escrow key again, the same one" \
  holds 'a["escrow_key"] == b["escrow_key"] and a["public_key_pem"] == b["public_key_pem"] and b["source"] == "stdin"' standby/escrow-provision.json standby/escrow-reprovision.json
failed_over compromise-report gcp-sev-snp "AMD SEV-SNP" standby gcp-sev-snp standby
# The order is asked of a record that has every event of the log: its steps say whether it has.
never standby/steps.txt 'audit log verify .*, and every event$' || in_order standby gcp-sev-snp

ask "a thief with the primary's stolen key wrote a heartbeat and a generation of its own, on a chip as real" \
  holds 'a["outcome"] == "stopped" and a["tee"] == "gcp-sev-snp" and a["sentinel"] == c["sentinel"] and a["measurement_hex"] != c["measurement_hex"]
    and a["last"]["generation"] == d["genome"]["generation"] + 1 and "gen-%06d.seal.json\n" % a["last"]["generation"] in b' standby/rogue-sentinel.json standby/rogue-outbox.txt primary/sentinel-identity.json standby/report.json
ask "the authority refused it by the measurement of that chip, and moved nothing" \
  holds 'a["status"] == "declined" and not a.get("release") and any(re.search("^heartbeat.json: .*attestation does not verify.*MEASUREMENT %s" % b["measurement_hex"], i) for i in a["ignored"])' standby/rogue-report.json standby/rogue-sentinel.json
ask "the sentinel's sealed key, carried to that chip, did not open" says standby/stolen-sealed-identity.err 'sealed secret "sentinel.seed": this host does not open it'

verdict "a broken primary's model went on on the standby, and a thief with its keys on another chip got nothing"
