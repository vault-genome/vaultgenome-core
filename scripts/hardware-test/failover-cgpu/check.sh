#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the failover-cgpu kit: a primary on Google Cloud is broken into, and
# its model goes on on a confidential GPU at Azure.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

broken_into
failed_over compromise-report azure-cgpu "an NVIDIA H100 in confidential mode at Azure" destination gcp-sev-snp authority
in_order authority azure-cgpu
gpu_proven

verdict "a model left a broken machine at Google and went on on a confidential GPU at Azure, which had proven itself first"
