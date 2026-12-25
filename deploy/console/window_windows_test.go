// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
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

// By what the system calls the parts of its dialog. The folder and the name are typed
// letter by letter: a text that is put there at once the dialog does not take for a
// person's. The name that stands there is without its kind where Windows hides that,
// and is typed so.
func saves(t *testing.T, _ int, folder, before, name string) {
	t.Helper()
	const getText, char, command, choose = 0x0d, 0x102, 0x111, 0xb1 // WM_GETTEXT, WM_CHAR, WM_COMMAND, EM_SETSEL
	const nameField, save = 1001, 1
	user32 := syscall.NewLazyDLL("user32.dll")
	of := func(s string) *uint16 {
		p, err := syscall.UTF16PtrFromString(s)
		require.NoError(t, err)
		return p
	}
	dialog := func() uintptr {
		w, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(of("#32770"))), uintptr(unsafe.Pointer(of("Save As"))))
		return w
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
	require.Eventually(t, func() bool { return dialog() != 0 }, time.Minute, 100*time.Millisecond, "the dialog comes")
	var stands string
	require.Eventually(t, func() bool {
		text := make([]uint16, 260)
		_, _, _ = user32.NewProc("EnumChildWindows").Call(dialog(), child, 0)
		_, _, _ = user32.NewProc("SendMessageW").Call(field, getText, uintptr(len(text)), uintptr(unsafe.Pointer(&text[0])))
		stands = syscall.UTF16ToString(text)
		return strings.HasPrefix(stands, name)
	}, time.Minute, 100*time.Millisecond, "the dialog has the file's name")
	typed, err := syscall.UTF16FromString(folder + `\` + before + stands)
	require.NoError(t, err)
	_, _, _ = user32.NewProc("SendMessageW").Call(field, choose, 0, ^uintptr(0)) // all of it: the first letter takes its place
	for _, letter := range typed[:len(typed)-1] {
		_, _, _ = user32.NewProc("SendMessageW").Call(field, char, uintptr(letter), 0)
	}
	_, _, _ = user32.NewProc("PostMessageW").Call(dialog(), command, save, 0)
	require.Eventually(t, func() bool { return dialog() == 0 }, time.Minute, 100*time.Millisecond, "the dialog goes")
}

// processes are those of a name with these words in their command lines, and of
// that parent where one is given.
func processes(name, words string, parent ...int) (are []int) {
	all, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = syscall.CloseHandle(all) }()
	p := syscall.ProcessEntry32{Size: uint32(unsafe.Sizeof(syscall.ProcessEntry32{}))}
	for err = syscall.Process32First(all, &p); err == nil; err = syscall.Process32Next(all, &p) {
		if syscall.UTF16ToString(p.ExeFile[:]) == name && strings.Contains(startedAs(p.ProcessID), words) &&
			(len(parent) == 0 || int(p.ParentProcessID) == parent[0]) {
			are = append(are, int(p.ProcessID))
		}
	}
	return are
}

const mayAsk = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION

// startedAs is a process's command line, or nothing where the system does not say.
func startedAs(pid uint32) string {
	const commandLine = 60 // ProcessCommandLineInformation
	p, err := syscall.OpenProcess(mayAsk, false, pid)
	if err != nil {
		return ""
	}
	defer func() { _ = syscall.CloseHandle(p) }()
	var said struct { // a UNICODE_STRING, and behind it what it points to
		bytes, room uint16
		at          uintptr
		letters     [1 << 15]uint16
	}
	var size uint32
	_, _, _ = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess").Call(uintptr(p), commandLine,
		uintptr(unsafe.Pointer(&said)), unsafe.Sizeof(said), uintptr(unsafe.Pointer(&size)))
	return syscall.UTF16ToString(said.letters[:said.bytes/2])
}

// one is the process alone in its list. It is 0 where there is none, or more.
func one(are []int) int {
	if len(are) != 1 {
		return 0
	}
	return are[0]
}

func windowOf(home string) int  { return one(processes("Vault Genome.exe", home)) }
func programOf(home string) int { return one(processes("vgconsole.exe", home)) }

// The engine's own first process is the window's child, and each that holds a page
// is a child of that one.
var engine = []func(window int) []int{
	func(window int) []int { return processes(engineName, "--type=renderer", one(browserOf(window))) },
	browserOf,
}

const engineName = "msedgewebview2.exe"

func browserOf(window int) []int { return processes(engineName, "", window) }

func alive(pid int) bool {
	const stillActive = 259 // STILL_ACTIVE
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
