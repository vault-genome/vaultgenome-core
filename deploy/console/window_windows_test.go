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
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// As by a person who clicks once too often.
func runs(t *testing.T, app, home string, passes ...string) {
	t.Helper()
	for range 2 {
		require.NoError(t, exec.Command(app, append([]string{"--data-dir", home}, passes...)...).Start())
	}
}

// By the installer's own word that such a file is this application's, and by its
// name in a terminal.
func opens(app string) [][]string { return [][]string{{"cmd", "/c", "start", ""}, {app}} }

// The folder is written before the name that stands in the dialog, and its button
// pressed until the dialog goes: one that has just come does not hear it yet.
func saves(t *testing.T, _ int, folder string) {
	t.Helper()
	const setText, getText, command = 0x0c, 0x0d, 0x111 // WM_SETTEXT, WM_GETTEXT, WM_COMMAND
	const nameField, save = 1001, 1                     // what the system's dialog calls them
	user32 := syscall.NewLazyDLL("user32.dll")
	of := func(s string) *uint16 {
		p, err := syscall.UTF16PtrFromString(s)
		require.NoError(t, err)
		return p
	}
	var field uintptr
	child := syscall.NewCallback(func(w, _ uintptr) uintptr {
		class := make([]uint16, 16)
		_, _, _ = user32.NewProc("GetClassNameW").Call(w, uintptr(unsafe.Pointer(&class[0])), uintptr(len(class)))
		if id, _, _ := user32.NewProc("GetDlgCtrlID").Call(w); id == nameField && syscall.UTF16ToString(class) == "Edit" {
			field = w
		}
		return 1
	})
	to := ""
	require.Eventually(t, func() bool {
		dialog, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(of("#32770"))), uintptr(unsafe.Pointer(of("Save As"))))
		if dialog == 0 {
			return to != ""
		}
		_, _, _ = user32.NewProc("EnumChildWindows").Call(dialog, child, 0)
		if to == "" {
			named := make([]uint16, 260)
			_, _, _ = user32.NewProc("SendMessageW").Call(field, getText, uintptr(len(named)), uintptr(unsafe.Pointer(&named[0])))
			if named[0] == 0 {
				return false
			}
			to = folder + `\` + syscall.UTF16ToString(named)
		}
		_, _, _ = user32.NewProc("SendMessageW").Call(field, setText, 0, uintptr(unsafe.Pointer(of(to))))
		_, _, _ = user32.NewProc("PostMessageW").Call(dialog, command, save, 0)
		return false
	}, time.Minute, time.Second, "the dialog comes with a name in it, and goes")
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

// one is the process alone in its list. It is 0 where there is none, or more.
func one(are []int) int {
	if len(are) != 1 {
		return 0
	}
	return are[0]
}

func windowOf(home string) int  { return one(processes("Name='Vault Genome.exe'", home)) }
func programOf(home string) int { return one(processes("Name='vgconsole.exe'", home)) }

// The engine's own first process is the window's child, and each that holds a page
// is a child of that one.
var engine = []func(window int) []int{
	func(window int) []int {
		return processes(fmt.Sprintf("ParentProcessId=%d", one(browserOf(window))), "--type=renderer")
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
