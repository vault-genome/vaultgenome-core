// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window && (darwin || linux)

package console

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// process is the one that runs with those words in its command line. It is 0
// where none does, or more than one.
func process(words string) int {
	said, _ := exec.Command("pgrep", "-f", words).Output()
	pid, _ := strconv.Atoi(strings.TrimSpace(string(said)))
	return pid
}

func programOf(home string) int { return process("vgconsole --window --data-dir " + home) }

func alive(pid int) bool { return pid != 0 && syscall.Kill(pid, 0) == nil }

func kills(pid int) {
	if pid != 0 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func closes(t *testing.T, window int) {
	t.Helper()
	require.NoError(t, syscall.Kill(window, syscall.SIGTERM))
}
