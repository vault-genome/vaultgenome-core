// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func runs(t *testing.T, app, home string, passes ...string) {
	t.Helper()
	screen, err := exec.Command("/usr/sbin/ioreg", "-r", "-k", "IOConsoleLocked", "-d", "1").Output()
	require.NoError(t, err)
	require.NotContains(t, string(screen), `"IOConsoleLocked" = Yes`, "the screen is locked: WebKit suspends the page of a window that nobody can see")
	with := append(append([]string{"-n", "-a", app}, passes...), "--args", "--data-dir", home)
	said, err := exec.Command("/usr/bin/open", with...).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

// As the Finder opens a file of an application.
func opens(app string) [][]string { return [][]string{{"/usr/bin/open", "-a", app}} }

// By the keys a person has for it: the folder is asked for by its name, and Return
// saves. Whoever runs the test must be let control the computer (System Settings,
// Privacy & Security, Accessibility).
func saves(t *testing.T, window int, folder string) {
	t.Helper()
	within, done := context.WithTimeout(context.Background(), 2*time.Minute)
	defer done()
	said, err := exec.CommandContext(within, "/usr/bin/osascript", "-e", `on run {thePid, thePlace}
	tell application "System Events"
		set theConsole to first process whose unix id is (thePid as integer)
		repeat until exists sheet 1 of window 1 of theConsole
			delay 0.5
		end repeat
		set frontmost of theConsole to true
		delay 1
		keystroke "g" using {command down, shift down}
		delay 2
		keystroke thePlace
		delay 2
		keystroke return
		delay 2
		keystroke return
	end tell
end run`, strconv.Itoa(window), folder).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

func windowOf(home string) int { return process("Vault Genome --data-dir " + home) }

// The process that holds a page is a child of launchd, which knows whose it is.
var engine = []func(window int) []int{func(window int) (of []int) {
	said, _ := exec.Command("/bin/launchctl", "print", "pid/"+strconv.Itoa(window)).Output()
	for _, m := range regexp.MustCompile(`([1-9]\d*)\s+-\s+com\.apple\.WebKit\.WebContent\.`).FindAllSubmatch(said, -1) {
		pid, _ := strconv.Atoi(string(m[1]))
		of = append(of, pid)
	}
	return of
}}
