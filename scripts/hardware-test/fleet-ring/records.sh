#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# On a machine of the clouds, in the kit's home of the machine: every two
# seconds, the names of the bundles it holds whole (chains.index) and the
# state of the run's units on it (units.txt), each written whole — what the
# runner's mirror of the machine reads, so that no bundle crosses to it.
set -u
cd "${1:?records.sh <home>}" || exit 1
while :; do
  find chains -name 'gen-*.genome' 2> /dev/null | sort > .chains.index && mv -f .chains.index chains.index
  systemctl list-units --all --plain --no-legend 'vg-*.service' | awk '{print $1, $3}' > .units.txt && mv -f .units.txt units.txt
  sleep 2
done
