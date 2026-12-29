# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What the guest of a deployment is at, shown while deploy.sh waits for its
# record. Sourced by deploy/{aws,azure,gcp}/deploy.sh.
#
#   vg_last_step FILE  the last step on the serial console in FILE, whole. The
#                      console also holds what others write there, and bytes
#                      that are no text.
#   vg_show_step FILE  shows it on one line, rewritten in place and cut to the
#                      terminal's width: a wrapped line would not be erased by
#                      the carriage return.

vg_last_step() (
  export LC_ALL=C
  { grep -ao '== [a-z].*' "$1" || true; } | tail -1 | tr -d '\r\000' | cut -c4-
)

vg_show_step() {
  local step
  step="$(vg_last_step "$1")"
  [ -z "$step" ] || printf '\r  %.*s\033[K' "$(( ${COLUMNS:-$(tput cols 2>/dev/null || echo 80)} - 4 ))" "$step"
}
