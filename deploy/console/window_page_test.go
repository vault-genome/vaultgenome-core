// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window && (darwin || linux || windows)

package console

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shows opens the application with a page of the test's that runs that script. A
// program runs in home already, as the next one hears, and this is its page: the
// address it says goes on there while it is itself still being loaded. Its /away
// sends whoever comes to another address. asked is how often the window, or the page,
// came for something.
func shows(t *testing.T, script, away string) (home string, asked func(path string) int) {
	t.Helper()
	app := os.Getenv("VG_APP")
	require.NotEmpty(t, app, "VG_APP names the application")
	var mu sync.Mutex
	came := map[string]int{}
	program := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		came[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, away, http.StatusFound)
		case "/":
			// An engine may look at nothing before some kilobytes have come.
			_, _ = fmt.Fprintf(w, `<!doctype html><title>Vault Genome</title><!--%8192s--><script>location.assign("/page")</script>`, "")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case "/page":
			_, _ = fmt.Fprintf(w, `<!doctype html><title>Vault Genome</title><body><script>setInterval(() => fetch("/still"), 1000);%s</script>`, script)
		}
	}))
	t.Cleanup(program.Close)
	home = filepath.Join(t.TempDir(), "home")
	require.NoError(t, os.Mkdir(home, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "running.url"), []byte(program.URL+"/#t=it"), 0o600))
	t.Cleanup(func() {
		window := windowOf(home)
		kills(window)
		for _, of := range engine { // the next window would share what is left of it
			require.Eventually(t, func() bool { return len(of(window)) == 0 }, time.Minute, 100*time.Millisecond)
		}
	})
	runs(t, app, home)
	asked = func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return came[path]
	}
	require.Eventually(t, func() bool { return asked("/page") > 0 && windowOf(home) != 0 }, time.Minute, 100*time.Millisecond)
	return home, asked
}

// stays is for longer than a window waits before it runs a program again: the page
// is there still, and is the one that came first.
func stays(t *testing.T, asked func(string) int) {
	t.Helper()
	by := asked("/still") + 12
	require.Eventually(t, func() bool { return asked("/still") >= by }, time.Minute, 100*time.Millisecond, "the page is there still")
	require.Equal(t, 1, asked("/"), "its program was not run again")
	require.Equal(t, 1, asked("/page"), "the page was not loaded anew")
}

// The page gives a person a file, such as the pass of somebody they invited. The
// system's own dialog asks where it goes, with the name the page gave it. The person
// puts a 2 before that name, and there the file is. It is still of its kind: the dialogs
// of Windows and macOS hide that at first, and give it to a name that has none.
func TestWindowSaves(t *testing.T) {
	const name, kind, file = "Олег", ".vgpass", `{"name": "Олег"}`
	folder := t.TempDir()
	home, asked := shows(t, fmt.Sprintf(`
const a = document.createElement("a");
a.href = URL.createObjectURL(new Blob([%q], {type: "application/json"}));
a.download = %q; document.body.appendChild(a); a.click(); a.remove();`, file, name+kind), "")
	saves(t, windowOf(home), folder, "2", name)
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(filepath.Join(folder, "2"+name+kind))
		return err == nil && string(raw) == file
	}, time.Minute, 100*time.Millisecond, "the file is where the person said")
	stays(t, asked)
}

// Nothing but the program's page is shown, neither in its place nor beside it, and
// no other address so much as hears of it, in whatever way the page goes there. An
// engine may ask for a page before it knows whether it is to be shown, and does so now
// and then: the page goes each way twenty times.
func TestWindowShowsNothingElse(t *testing.T) {
	var mu sync.Mutex
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = append(elsewhere, fmt.Sprint(r.Method, " ", r.URL.Path, " ", r.Header))
	}))
	t.Cleanup(other.Close)
	_, asked := shows(t, fmt.Sprintf(`
const there = %q, made = (what, is) => document.body.appendChild(Object.assign(document.createElement(what), is));
const ways = [
	() => open(there + "/beside"),
	() => location.assign(there + "/instead"),
	() => location.assign("/away"),
	() => location.assign("about:blank"),
	() => made("a", {href: there + "/given", download: "it"}).click(),
	() => made("form", {action: there + "/sent", method: "post"}).submit(),
];
for (let i = 0; i < 20 * ways.length; i++) setTimeout(ways[i %% ways.length], 50 * i);`, other.URL), other.URL+"/away")
	defer func() { // whatever became of the page
		mu.Lock()
		defer mu.Unlock()
		assert.Empty(t, elsewhere, "nobody came to another address")
	}()
	stays(t, asked)
}
