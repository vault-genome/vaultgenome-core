#!/bin/bash
# closely.sh TIMES: the tests of the window's page (deploy/console/window_page_test.go), TIMES times each, with a picture
# of the screen every few seconds and what the system says of the dialog that stands there (look/). Of the branch
# trial/console-applications alone: it is not merged.
cd "$(dirname "$0")/../.." || exit 2
bad=0
# shellcheck source=/dev/null
. .github/trial/window.sh
makes > makes.log 2>&1 || { tail -40 makes.log; exit 2; }
mkdir -p look

watches() {
  local at
  case "$RUNNER_OS" in
    macOS)
      while :; do
        at="$(date +%H%M%S)"
        screencapture -x -t jpg "look/$at.jpg" && sips -Z 1200 "look/$at.jpg" > /dev/null
        echo "$at $(osascript -e 'tell application "System Events"
          set out to ""
          repeat with p in (every process whose name is "Vault Genome")
            set out to out & (unix id of p) & " frontmost " & (frontmost of p) & " windows " & (count windows of p)
            if exists window 1 of p then set out to out & " sheets " & (count sheets of window 1 of p)
          end repeat
          return out
        end tell' 2>&1)" >> look/said.txt
        sleep 3
      done ;;
    Windows) powershell -NoProfile -ExecutionPolicy Bypass -File .github/trial/watch.ps1 look ;;
  esac
}
watches &
watcher=$!
for i in $(seq "$1"); do
  for one in TestWindowSaves TestWindowShowsNothingElse; do
    echo "== $i. $one, $(date +%H:%M:%S)"
    go test -count=1 -v -timeout 12m -tags window -run "^$one\$" ./deploy/console 2>&1 | grep -v '^=== '
    [ "${PIPESTATUS[0]}" = 0 ] || bad=$((bad + 1))
    ends
  done
done
kill "$watcher"
[ ! -f look/said.txt ] || uniq -c -f 1 look/said.txt | cut -c1-300
echo "$bad failed"
[ "$bad" = 0 ]
