#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
# What a save panel of the Mac's makes of a file's kind once a person has given the file another name: with the kind
# asked for by the program and not, and with the kinds of files shown by the system and not. Of the branch
# trial/console-applications alone: it is not merged.
cd "$(dirname "$0")/../.." || exit 2
swiftc -O .github/trial/panel.swift -o "$RUNNER_TEMP/panel" || exit 2
mkdir -p look
sw_vers -productVersion
n=0
for shown in false true; do
  defaults write -g AppleShowAllExtensions -bool "$shown"
  for kind in kept free; do
    for way in "before the name" "before the name, and the rest cut" "over what is marked" "over all of it" "the end taken back"; do
      n=$((n + 1))
      "$RUNNER_TEMP/panel" "$kind" > "$RUNNER_TEMP/said" 2>&1 &
      its=$!
      field="$(perl -e 'alarm 60; exec @ARGV' osascript -l JavaScript .github/trial/panel.js "$its" "$way" "look/panel-$n.jpg" 2>&1)"
      kill "$its" 2> /dev/null; wait "$its" 2> /dev/null
      echo "$n. kinds shown: $shown | its kind: $kind | $way | the field: $field | the file: $(tail -1 "$RUNNER_TEMP/said")"
    done
  done
done
defaults delete -g AppleShowAllExtensions
