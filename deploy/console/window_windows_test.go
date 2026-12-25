// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func runs(t *testing.T, app, home, pass string) {
	t.Helper()
	require.NoError(t, exec.Command(app, "--data-dir", home, pass).Start())
}

// By the installer's own word that such a file is this application's.
func opens(t *testing.T, _, pass string) {
	t.Helper()
	said, err := exec.Command("cmd", "/c", "start", "", pass).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

// process is that program with those words in its command line, or 0.
func process(program, words string) int {
	said, _ := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf(
		`(Get-CimInstance Win32_Process -Filter "Name='%s'" | Where-Object { $_.CommandLine.Contains('%s') } | Select-Object -First 1).ProcessId`, program, words)).Output()
	pid, _ := strconv.Atoi(strings.TrimSpace(string(said)))
	return pid
}

func windowOf(home string) int  { return process("Vault Genome.exe", home) }
func programOf(home string) int { return process("vgconsole.exe", home) }

func alive(pid int) bool {
	const mayAsk, stillActive = 0x1000, 259 // PROCESS_QUERY_LIMITED_INFORMATION, STILL_ACTIVE
	p, err := syscall.OpenProcess(mayAsk, false, uint32(pid))
	if err != nil {
		return false
	}
	defer func() { _ = syscall.CloseHandle(p) }()
	var code uint32
	return syscall.GetExitCodeProcess(p, &code) == nil && code == stillActive
}

func kills(pid int) {
	if p, err := os.FindProcess(pid); err == nil && pid != 0 {
		_ = p.Kill()
	}
}

// Without /F, taskkill asks the window to close, as its button does.
func closes(t *testing.T, window int) {
	t.Helper()
	said, err := exec.Command("taskkill", "/PID", strconv.Itoa(window)).CombinedOutput()
	require.NoError(t, err, "%s", said)
}
