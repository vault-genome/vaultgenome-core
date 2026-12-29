# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# How the run.sh of a kit with a judge ends (judge.sh). It defines cleanup,
# which sets LEFT when a machine may still run, and says
#
#   . "$HERE/../end.sh"
#   trap end EXIT
#
# When the results of a machine come, it puts the folder they are in into RECORD.
#
# The clean-up is first: no machine waits for the judge, and none stays because
# of what it says. The judge is last, also after a run that did not finish, so
# that a person reads what is missing. The run ends with 0 for PASS and with 1
# for FAIL. PASS does not make a run that failed a good one: it keeps its code.
# A machine that may still run makes it 4.
# shellcheck source=drop.sh
. "${BASH_SOURCE[0]%/*}/drop.sh"
RECORD="" LEFT=""

end() {
  local code=$?
  cleaning "$HERE"
  cleanup
  if [ -n "$RECORD" ]; then
    if ! bash "$HERE/check.sh" "$RECORD"; then
      code=1
    elif [ "$code" != 0 ]; then
      echo "The record passes, but the run did not finish cleanly: see above."
    fi
    [ -z "$LEFT" ] || echo "A machine may still run and cost money: see WARNING above."
  fi
  [ -z "$LEFT" ] || code=4
  exit "$code"
}
