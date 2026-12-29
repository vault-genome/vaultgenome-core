#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the failover-tdx-authority kit: the same failover, with the authority
# itself on Intel TDX and its escrow key sealed to that machine's vTPM.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

broken_into
ask "the recovery ceremony gave the authority its escrow key again, the same one" \
  holds 'a["escrow_key"] == b["escrow_key"] and a["public_key_pem"] == b["public_key_pem"] and b["source"] == "stdin"' authority/escrow-provision.json authority/escrow-reprovision.json
failed_over compromise-report gcp-tdx "Intel TDX" destination gcp-tdx authority
in_order authority gcp-tdx

verdict "an authority on Intel TDX, its escrow key sealed to its vTPM, moved a model off a broken machine"
