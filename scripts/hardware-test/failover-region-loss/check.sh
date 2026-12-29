#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the failover-region-loss kit: the primary goes dark without a word, and
# its silence alone moves the model to a confidential GPU at another provider.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

dark() { says primary/steps.txt '^sentinel running when the power went: yes$' && says primary/steps.txt '^generation 2 when the power went: still training$'; }
ask "the primary lost its power in the middle of training, with its sentinel on watch" dark
ask "its last word was that all is well: no report of a break-in" \
  holds 'a["status"] == "watching" and a["at"] == b["trigger"]["at"]' authority/last-heartbeat.json authority/report.json
ask "the policy lets nothing but silence move the model" \
  holds 'a["triggers"]["compromise_report"] is False and a["triggers"]["heartbeat_timeout_seconds"] > 0' authority/failover-policy.json
gone() { says operator/operator-destroy.txt ' status=TERMINATED$' && says operator/operator-destroy.txt ' after delete: .*was not found' && says operator/operator-destroy.txt ' disks named .* left: none$'; }
ask "the machine was then deleted with its disk, and nothing of it is left" gone
failed_over heartbeat-timeout azure-cgpu "an NVIDIA H100 in confidential mode at Azure" destination gcp-sev-snp authority
in_order authority azure-cgpu
gpu_proven

verdict "a machine went dark without a word, and its model went on on a confidential GPU at another provider"
