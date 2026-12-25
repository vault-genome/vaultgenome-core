// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// On macOS a person opens an application, or a file of its, in the Finder.
func open(t *testing.T, args ...string) {
	t.Helper()
	said, err := exec.Command("/usr/bin/open", args...).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

func runs(t *testing.T, app, home, pass string) {
	t.Helper()
	screen, err := exec.Command("/usr/sbin/ioreg", "-r", "-k", "IOConsoleLocked", "-d", "1").Output()
	require.NoError(t, err)
	require.NotContains(t, string(screen), `"IOConsoleLocked" = Yes`, "the screen is locked: WebKit suspends the page of a window that nobody can see")
	open(t, "-n", "-a", app, pass, "--args", "--data-dir", home)
}

func opens(t *testing.T, app, pass string) {
	t.Helper()
	open(t, "-a", app, pass)
}

func windowOf(home string) int { return process("Vault Genome --data-dir " + home) }
