#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the failover-tdx kit: a primary on AMD SEV-SNP is broken into, and
# its model goes on in an Intel TDX Trust Domain.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

broken_into
failed_over compromise-report gcp-tdx "Intel TDX" destination gcp-sev-snp authority
in_order authority gcp-tdx
ask "Intel's signed documents for the standby's chip are kept, so that its quote can be judged again without us" \
  there authority/cache-pcs-tdx-qe-identity.json authority/cache-pcs-tdx-qe-identity.issuer-chain.pem \
  authority/cache-pcs-tdx-tcb-*.json authority/cache-pcs-tdx-tcb-*.issuer-chain.pem

verdict "a model left a broken AMD machine and went on on Intel TDX, which had proven its chip before it got the key"
