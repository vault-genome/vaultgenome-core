// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// As by a person who clicks once too often.
func runs(t *testing.T, app, home string, passes ...string) {
	t.Helper()
	for range 2 {
		cmd := exec.Command(app, append([]string{"--data-dir", home}, passes...)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Start())
		go func() { _ = cmd.Wait() }()
	}
}

// By the package's own word that such a file is this application's, and by its
// name in a terminal.
func opens(app string) [][]string { return [][]string{{"gio", "open"}, {app}} }

// By the keys a person has for it: the folder, and more, is written before the name
// that stands there, and Return saves.
func saves(t *testing.T, _ int, folder, before, _ string) {
	t.Helper()
	within, done := context.WithTimeout(context.Background(), time.Minute)
	defer done()
	for _, keys := range [][]string{ // one by one, so that they go where the focus is, as a keyboard's do
		{"search", "--sync", "--onlyvisible", "--name", "^Save$", "windowfocus", "--sync"},
		{"key", "Home"},
		{"type", folder + "/" + before},
		{"key", "Return"},
	} {
		said, err := exec.CommandContext(within, "xdotool", keys...).CombinedOutput()
		require.NoError(t, err, "%s", said)
	}
}

func windowOf(home string) int { return process("vault-genome --data-dir " + home) }

var engine = []func(window int) []int{func(window int) (of []int) {
	said, _ := exec.Command("pgrep", "-P", strconv.Itoa(window), "-f", "WebKitWebProcess").Output()
	for _, line := range strings.Fields(string(said)) {
		pid, _ := strconv.Atoi(line)
		of = append(of, pid)
	}
	return of
}}

// A person opens a pass at the moment that the window which stands is leaving. The
// application's name on the session's bus is that window's until it has left. By then
// the one that was opened has found the name taken: the other is gone when it is asked
// for, or is asked and gives no answer, or has answered and is gone when it is given the
// pass. In each case the one that was opened is the window, and has the pass.
func TestWindowOpenedAsAnotherLeaves(t *testing.T) {
	const asks, gives = "DescribeAll", "\x04\x00\x00\x00Open\x00" // as the bus has them
	leaves := func(window int) {
		kills(window)
		for range 600 {
			said, _ := exec.Command("gdbus", "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
				"--method", "org.freedesktop.DBus.NameHasOwner", "com.vaultgenome.console").Output()
			if strings.Contains(string(said), "false") {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for _, c := range []struct {
		when, says string
		then       func(window int)
	}{
		{"asked", asks, leaves},
		{"unanswered", asks, func(window int) {
			_ = syscall.Kill(window, syscall.SIGSTOP)
			time.AfterFunc(time.Second, func() { kills(window) })
		}},
		{"given", gives, leaves},
	} {
		t.Run(c.when, func(t *testing.T) {
			home, asked := shows(t, `async function openPass(pass) { await fetch("/" + await pass.text()); return false; }`, "")
			window := windowOf(home)
			require.NotZero(t, window)
			pass := filepath.Join(t.TempDir(), "anna.vgpass")
			require.NoError(t, os.WriteFile(pass, []byte("anna"), 0o600))
			cmd := exec.Command(os.Getenv("VG_APP"), "--data-dir", home, pass)
			cmd.Env = append(os.Environ(), "DBUS_SESSION_BUS_ADDRESS="+through(t, c.says, func() { c.then(window) }))
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			require.NoError(t, cmd.Start())
			go func() { _ = cmd.Wait() }()
			require.Eventually(t, func() bool { return asked("/anna") == 1 && windowOf(home) == cmd.Process.Pid }, time.Minute, 100*time.Millisecond)
			require.Equal(t, 2, asked("/page"), "a page for each window")
		})
	}
}

// through is an address of the session's bus that leads there through the test. What a
// program says goes on as it is; where it says that word for the first time, then runs
// before it goes on.
func through(t *testing.T, word string, then func()) string {
	t.Helper()
	bus, _, _ := strings.Cut(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), ",")
	bus = strings.NewReplacer("unix:path=", "", "unix:abstract=", "@").Replace(bus)
	at := filepath.Join(t.TempDir(), "bus")
	ln, err := net.Listen("unix", at)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var once sync.Once
	carries := func(from, to net.Conn, hears func(said []byte)) {
		defer func() { _ = to.Close() }()
		said := make([]byte, 1<<16)
		for {
			n, err := from.Read(said)
			if err != nil {
				return
			}
			hears(said[:n])
			if _, err := to.Write(said[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			program, err := ln.Accept()
			if err != nil {
				return
			}
			daemon, err := net.Dial("unix", bus)
			if err != nil {
				_ = program.Close()
				continue
			}
			go carries(daemon, program, func([]byte) {})
			go carries(program, daemon, func(said []byte) {
				if bytes.Contains(said, []byte(word)) {
					once.Do(then)
				}
			})
		}
	}()
	return "unix:path=" + at
}
