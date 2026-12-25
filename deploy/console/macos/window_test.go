// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin && window

// The macOS application, run as a person runs it and watched from outside:
//
//	VG_APP="…/Vault Genome.app" go test -tags window ./deploy/console/macos
package macos

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// opens has the Finder open the application, with files or without.
func opens(t *testing.T, args ...string) {
	t.Helper()
	said, err := exec.Command("/usr/bin/open", args...).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

// process is the one that runs with those words in its command line, or 0.
func process(words string) int {
	said, _ := exec.Command("/usr/bin/pgrep", "-f", words).Output()
	pid, _ := strconv.Atoi(strings.TrimSpace(string(said)))
	return pid
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// ask has the program that runs in home answer, as its page has it.
func ask(home, path string, out any) error {
	raw, err := os.ReadFile(filepath.Join(home, "running.url"))
	if err != nil {
		return err
	}
	base, token, _ := strings.Cut(string(raw), "/#t=")
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-VG-Token", token)
	resp, err := (&http.Client{Timeout: time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// A person opens the pass they were sent: the application comes with that
// fleet. Its program dies, and is run again. Another pass, opened while the
// window stands, goes to that window. When the window is gone its program
// leaves by itself.
func TestWindow(t *testing.T) {
	app, home := os.Getenv("VG_APP"), filepath.Join(t.TempDir(), "home")
	require.NotEmpty(t, app, "VG_APP names the application")
	screen, err := exec.Command("/usr/sbin/ioreg", "-r", "-k", "IOConsoleLocked", "-d", "1").Output()
	require.NoError(t, err)
	require.NotContains(t, string(screen), `"IOConsoleLocked" = Yes`, "the screen is locked: WebKit suspends the page of a window that nobody can see")
	ring := fleettest.NewRing(t, 3)
	pass := func(port int) string { // nobody listens there
		at := map[string]string{}
		for i, m := range ring.Custody {
			at[m.SigningKeyID] = fmt.Sprintf("127.0.0.1:%d", port+i)
		}
		p, err := console.NewFleetPass(ring.Raw, ring.Operator.Public(), fleettest.OperatorKeyID, at)
		require.NoError(t, err)
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "anna.vgpass")
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		return path
	}
	soon := func(is func() bool, what string) {
		t.Helper()
		require.Eventually(t, is, 20*time.Second, 100*time.Millisecond, what)
	}
	fleet := func() bool {
		var shown struct{ Pass bool }
		return ask(home, "/api/fleet", &shown) == nil && shown.Pass
	}
	keeps := func(addr string) func() bool {
		return func() bool {
			raw, err := os.ReadFile(filepath.Join(home, "fleet.json"))
			return err == nil && strings.Contains(string(raw), addr)
		}
	}

	started := time.Now()
	opens(t, "-n", "-a", app, pass(11), "--args", "--data-dir", home)
	soon(fleet, "the pass it was opened with is open")
	window, program := process("Vault Genome --data-dir "+home), process("vgconsole --window --data-dir "+home)
	require.NotZero(t, window)
	require.NotZero(t, program)
	t.Cleanup(func() { _ = syscall.Kill(window, syscall.SIGKILL) })

	opens(t, "-a", app, pass(21))
	soon(keeps(`"127.0.0.1:21"`), "the other pass went to the window that stands")
	require.Equal(t, window, process("Vault Genome --data-dir "+home))

	time.Sleep(time.Until(started.Add(11 * time.Second))) // one that dies at once is not run over and over
	require.NoError(t, syscall.Kill(program, syscall.SIGKILL))
	soon(func() bool {
		again := process("vgconsole --window --data-dir " + home)
		return again != 0 && again != program && fleet()
	}, "the program is run again")
	program = process("vgconsole --window --data-dir " + home)

	require.NoError(t, syscall.Kill(window, syscall.SIGTERM))
	time.Sleep(5 * time.Second)
	require.True(t, alive(program), "another window may have its page open")
	require.Eventually(t, func() bool { return !alive(program) }, 2*time.Minute, time.Second, "it leaves by itself")
	require.NoFileExists(t, filepath.Join(home, "running.url"))
}
