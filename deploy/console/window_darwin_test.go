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
// saves in it, under the name that stands there with what is written before it. The
// file's kind, on a Mac that shows the kinds of files, is taken off that name a letter
// at a time: so the dialog lets go of it. It takes no Return while something covers it,
// such as the window in which the folder was given, which is slow to go: Return is
// pressed until the dialog is gone.
// What is there the window server says. Whoever runs the test must be let control
// the computer (System Settings, Privacy & Security, Accessibility).
func saves(t *testing.T, window int, folder, before, name string) {
	t.Helper()
	within, done := context.WithTimeout(context.Background(), 2*time.Minute)
	defer done()
	said, err := exec.CommandContext(within, "/usr/bin/osascript", "-l", "JavaScript", "-e", `function run([window, folder, before, name]) {
	ObjC.import("CoreGraphics")
	const shown = () => ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, 0)))
		.filter(w => w.kCGWindowOwnerPID == window).length
	const person = Application("System Events")
	while (shown() < 2) delay(0.5)
	delay(2)
	person.keystroke("g", {using: ["command down", "shift down"]})
	delay(2)
	person.keystroke(folder)
	delay(2)
	person.keystroke("\r")
	delay(2)
	person.keyCode(123, {using: "command down"}) // to the beginning of the name
	person.keystroke(before)
	person.keyCode(124, {using: "command down"}) // and to its end
	delay(1)
	// The name's field is the dialog's first, on macOS 27 within a group.
	const dialog = person.processes.whose({unixId: Number(window)})[0].windows[0].sheets[0]
	const stands = [dialog, ...dialog.splitterGroups()].flatMap(part => part.textFields())[0].value()
	for (let i = before.length + name.length; i < stands.length; i++) person.keyCode(51)
	do {
		delay(1)
		person.keystroke("\r")
		delay(1)
	} while (shown() > 1)
}`, strconv.Itoa(window), folder, before, name).CombinedOutput()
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
