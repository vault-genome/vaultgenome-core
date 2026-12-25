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

// processes are those a question to the system names, with those words in their
// command lines.
func processes(question, words string) (are []int) {
	said, _ := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf(
		`Get-CimInstance Win32_Process -Filter "%s" | Where-Object { $_.CommandLine.Contains('%s') } | ForEach-Object { $_.ProcessId }`, question, words)).Output()
	for _, line := range strings.Fields(string(said)) {
		pid, _ := strconv.Atoi(line)
		are = append(are, pid)
	}
	return are
}

func first(are []int) int {
	if len(are) == 0 {
		return 0
	}
	return are[0]
}

func windowOf(home string) int  { return first(processes("Name='Vault Genome.exe'", home)) }
func programOf(home string) int { return first(processes("Name='vgconsole.exe'", home)) }

// The engine's own first process is the window's child, and each that holds a page
// is a child of that one.
var engine = []func(window int) []int{
	func(window int) []int {
		return processes(fmt.Sprintf("ParentProcessId=%d", first(browserOf(window))), "--type=renderer")
	},
	browserOf,
}

func browserOf(window int) []int {
	return processes(fmt.Sprintf("Name='msedgewebview2.exe' AND ParentProcessId=%d", window), "")
}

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
