#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the returnpath-soak kit on Intel TDX: the one of the kit on AMD
# SEV-SNP, told that the chip is another.
#
# Usage: check.sh <record>
VG_FAMILY=gcp-tdx exec bash "$(dirname "$0")/../../gcp-sev-snp/returnpath-soak/check.sh" "$@"
