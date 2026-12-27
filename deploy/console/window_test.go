// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window && (darwin || linux || windows)

// The console's application, run as a person runs it and watched from outside,
// on the system it was made for:
//
//	VG_APP="…/Vault Genome.app" go test -tags window ./deploy/console
package console

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// Each system's file has: runs, which starts an application of its own, with a
// pass or without; opens, the commands that open another pass while it stands, by
// the name that has in the folder they are run in; saves, a person's answer to the
// dialog that asks which folder a file goes to; windowOf and programOf, the one
// process of the application that runs in home, or 0; engine, what of the system's
// engine holds the page of a window, any of which may die under it; alive; and
// closes, which closes a window as a person does.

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

// gone is a program that runs in home already, as the next one hears, and that
// nobody answers for by the time a window asks for its page.
func gone(t *testing.T, home string) {
	t.Helper()
	require.NoError(t, os.Mkdir(home, 0o700))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	said := http.NewServeMux()
	said.HandleFunc("GET /api/ping", func(http.ResponseWriter, *http.Request) { _ = ln.Close() })
	go func() { _ = http.Serve(ln, said) }()
	require.NoError(t, os.WriteFile(filepath.Join(home, "running.url"), []byte("http://"+ln.Addr().String()+"/#t=gone"), 0o600))
}

// A person opens the pass they were sent: one window comes with that fleet,
// though its first program is gone before the window has a page. The system's
// engine dies under the page, and a pass opened then is taken by the page that
// comes in its place. The program dies in its first seconds, and is run again.
// Nothing that dies is run again at once. Another pass, opened while the window
// stands and nothing in it moves, goes to that window. When the window is gone its
// program leaves by itself.
func TestWindow(t *testing.T) {
	app, home := os.Getenv("VG_APP"), filepath.Join(t.TempDir(), "home")
	require.NotEmpty(t, app, "VG_APP names the application")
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
		require.Eventually(t, is, time.Minute, 100*time.Millisecond, what)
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

	opened := func(with []string, port int, what string) {
		t.Helper()
		dir, name := filepath.Split(pass(port))
		cmd := exec.Command(with[0], append(with[1:], name)...)
		cmd.Dir = dir
		said, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", said)
		soon(keeps(fmt.Sprintf(`"127.0.0.1:%d"`, port)), what)
	}

	gone(t, home)
	t.Cleanup(func() { kills(windowOf(home)); kills(programOf(home)) })
	started := time.Now()
	runs(t, app, home, pass(11))
	soon(fleet, "the pass it was opened with is open")
	window := windowOf(home)
	require.NotZero(t, window)

	ways := opens(app)
	for i, of := range engine {
		died := of(window)
		require.NotEmpty(t, died)
		for _, pid := range died {
			kills(pid)
		}
		opened(ways[0], 21+10*i, "the page is there again, and takes a pass")
	}

	program := programOf(home)
	require.NotZero(t, program)
	time.Sleep(3 * time.Second) // by now the page that the pass led to is there, and its title alone says that it lost its program
	kills(program)
	soon(func() bool {
		again := programOf(home)
		return again != 0 && again != program && fleet()
	}, "the program is run again")
	pauses := time.Duration(2 + len(engine)) // the first program was gone, the engine died, the program did
	require.Greater(t, time.Since(started), pauses*10*time.Second, "one that dies at once is not run over and over")
	program = programOf(home)

	for i, way := range ways {
		time.Sleep(10 * time.Second) // by now nothing changes in the page, which would have the window look by itself
		opened(way, 51+10*i, "the other pass went to the window that stands")
	}
	require.Equal(t, window, windowOf(home))

	closes(t, window)
	soon(func() bool { return !alive(window) }, "the window is gone")
	time.Sleep(5 * time.Second)
	require.True(t, alive(program), "another window may have its page open")
	require.Eventually(t, func() bool { return !alive(program) }, 2*time.Minute, time.Second, "it leaves by itself")
	require.NoFileExists(t, filepath.Join(home, "running.url"))
}
