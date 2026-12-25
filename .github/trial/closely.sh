#!/bin/bash
# closely.sh TIMES: the tests of the window's page (deploy/console/window_page_test.go), TIMES times each, with a picture
# of the screen every few seconds and what the system says of the dialog that stands there (look/). Of the branch
# trial/console-applications alone: it is not merged.
cd "$(dirname "$0")/../.." || exit 2
bad=0
# shellcheck source=/dev/null
. .github/trial/window.sh
ELSEWHERE=TestWindowShowsNothingElse
[ "$RUNNER_OS" != Windows ] || ELSEWHERE="$ELSEWHERE $ELSEWHERE $ELSEWHERE $ELSEWHERE $ELSEWHERE $ELSEWHERE"
makes > makes.log 2>&1 || { tail -40 makes.log; exit 2; }
mkdir -p look

watches() {
  local at window="" was looks=0
  case "$RUNNER_OS" in
    macOS)
      # The window is not asked itself: the window server says what it shows. Once in a test, after half a minute, where
      # its process stands.
      while :; do
        at="$(date +%H%M%S)" was="$window"
        window="$(pgrep -x 'Vault Genome' | head -1)"
        if [ "$window" = "$was" ]; then looks=$((looks + 1)); else looks=0; fi
        screencapture -x -t jpg "look/$at.jpg" && sips -Z 1200 "look/$at.jpg" > /dev/null
        echo "$at ${window:-none}: $(osascript -l JavaScript .github/trial/windows.js "${window:-0}" 2>&1); $(pgrep -f openAndSavePanelService | wc -l | tr -d ' ') of the panel's" >> look/said.txt
        [ -z "$window" ] || [ "$looks" != 8 ] || sudo sample "$window" 1 -mayDie -file "look/$at.sample.txt" > /dev/null 2>&1
        sleep 3
      done ;;
    Windows) powershell -NoProfile -ExecutionPolicy Bypass -File .github/trial/watch.ps1 look ;;
  esac
}
watches &
watcher=$!
for i in $(seq "$1"); do
  for one in TestWindowSaves $ELSEWHERE; do
    echo "== $i. $one, $(date +%H:%M:%S)"
    go test -count=1 -v -timeout 12m -tags window -run "^$one\$" ./deploy/console 2>&1 | grep -v '^=== '
    [ "${PIPESTATUS[0]}" = 0 ] || bad=$((bad + 1))
    ends
  done
done
kill "$watcher"
[ ! -f look/said.txt ] || uniq -c -f 1 look/said.txt | cut -c1-300
[ "$RUNNER_OS" != macOS ] || log show --last 20m --style compact --predicate \
  'process == "Vault Genome" AND (eventMessage CONTAINS[c] "panel" OR eventMessage CONTAINS[c] "remote view")' > look/log.txt 2>&1
echo "$bad failed"
[ "$bad" = 0 ]
