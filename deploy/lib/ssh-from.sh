# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Who may reach port 22 of the machine that a deployment makes: the machine
# that deploys it, and nobody else, unless a person says otherwise. Sourced by
# deploy/aws/deploy.sh, by deploy/azure/deploy.sh and by the hardware kits that
# work on their machine over ssh.
#
#   vg_ssh_from URL [HOW]  prints this machine's address, as the service at URL
#                          sees it, in the form a.b.c.d/32. Where the service
#                          gives no address it says HOW a person names one, and
#                          fails: a port is never opened to everybody because an
#                          address is not known.

vg_ssh_from() {
  local seen
  seen="$(curl -fsS --max-time 10 "$1" 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ "$seen" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    printf '%s/32\n' "$seen"
    return 0
  fi
  echo "ERROR: $1 did not say what address this machine has, and port 22 is opened to that address alone: ${2:-pass --ssh-from <address>/32}" >&2
  return 1
}
