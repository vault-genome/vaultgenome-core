# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# How a VM leaves its host on Azure. Sourced by deploy.sh and by the kit
# scripts/hardware-test/azure-deploy.
#
#   vg_azure_move GROUP NAME  the VM goes to another host. Azure redeploys a VM
#                             four times in a row and fails at the fifth, until
#                             the VM has been stopped. Where it fails, the VM is
#                             stopped and started: that gives its host back and
#                             takes the one that Azure chooses, at times the same.

vg_azure_move() {
  az vm redeploy -g "$1" -n "$2" -o none && return 0
  echo "  Azure did not redeploy $2 (see above): it is stopped and started instead"
  az vm deallocate -g "$1" -n "$2" -o none && az vm start -g "$1" -n "$2" -o none
}
