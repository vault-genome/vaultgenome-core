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

# Whether a panel of the system's comes on this machine at all, and after how long: one that a program of the system's
# own asks for. Where it has not come after half a minute, where it and the panel's service stand.
theirs() {
  local its at i
  for i in 1 2 3; do
    osascript -e 'choose file name default name "theirs"' > /dev/null 2>&1 &
    its=$! at=0
    until [ "$(osascript -l JavaScript .github/trial/windows.js "$its" 2>&1)" != "no window" ] || [ "$at" = 100 ]; do
      at=$((at + 1)); sleep 1
      [ "$at" != 30 ] || stands "$its" "look/theirs-$i"
    done
    echo "the system's own program, $i: $(osascript -l JavaScript .github/trial/windows.js "$its" 2>&1), after $at looks" | tee -a look/said.txt
    kill "$its"; wait "$its" 2> /dev/null
  done
}

# Where a process and the services of the system's panels stand.
stands() {
  local one
  for one in "$1" $(pgrep -f openAndSavePanelService); do
    sudo sample "$one" 1 -mayDie -file "$2.$one.sample.txt" > /dev/null 2>&1
  done
}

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
        [ -z "$window" ] || [ "$looks" != 8 ] || stands "$window" "look/$at"
        sleep 3
      done ;;
    Windows) powershell -NoProfile -ExecutionPolicy Bypass -File .github/trial/watch.ps1 look ;;
  esac
}
[ "$RUNNER_OS" != macOS ] || theirs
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
[ "$RUNNER_OS" != macOS ] || log show --last 25m --info --debug --style compact --predicate \
  'processImagePath CONTAINS "openAndSavePanelService" OR (process == "Vault Genome" OR process == "osascript") AND (subsystem == "com.apple.AppKit" OR subsystem == "com.apple.xpc" OR subsystem CONTAINS "ViewBridge")' 2>&1 |
  head -c 40000000 > look/log.txt
echo "$bad failed"
[ "$bad" = 0 ]
