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

	"github.com/stretchr/testify/require"
)

// shows opens the application with a page of the test's that runs that script. A
// program runs in home already, as the next one hears, and this is its page.
// asked is how often the page itself, or it for something, came to the program.
func shows(t *testing.T, script string) (home string, asked func(path string) int) {
	t.Helper()
	app := os.Getenv("VG_APP")
	require.NotEmpty(t, app, "VG_APP names the application")
	var mu sync.Mutex
	came := map[string]int{}
	program := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		came[r.URL.Path]++
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, "<!doctype html><title>Vault Genome</title><body><script>%s</script>", script)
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
	require.Eventually(t, func() bool { return asked("/") > 0 && windowOf(home) != 0 }, time.Minute, 100*time.Millisecond)
	return home, asked
}

// The page gives a person a file, such as the pass of somebody they invited. The
// system's own dialog asks where it goes, with the name the page gave it, and
// there it is.
func TestWindowSaves(t *testing.T) {
	const name, file = "Олег.vgpass", `{"name": "Олег"}`
	folder := t.TempDir()
	home, _ := shows(t, fmt.Sprintf(`
const a = document.createElement("a");
a.href = URL.createObjectURL(new Blob([%q], {type: "application/json"}));
a.download = %q; document.body.appendChild(a); a.click(); a.remove();`, file, name))
	saves(t, windowOf(home), folder)
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(filepath.Join(folder, name))
		return err == nil && string(raw) == file
	}, time.Minute, 100*time.Millisecond, "the file is where the person said")
}

// Nothing but the program's page is shown, neither in its place nor beside it,
// and the page stays as it is where it was to give way.
func TestWindowShowsNothingElse(t *testing.T) {
	elsewhere := make(chan string, 100)
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { elsewhere <- r.URL.Path }))
	t.Cleanup(other.Close)
	_, asked := shows(t, fmt.Sprintf(`
open(%q);
location.assign(%q);
setTimeout(() => fetch("/still"), 12000);`, other.URL+"/beside", other.URL+"/instead"))
	require.Eventually(t, func() bool { return asked("/still") > 0 }, time.Minute, 100*time.Millisecond, "the page is there still")
	require.Empty(t, elsewhere, "nobody came to another address")
	require.Equal(t, 1, asked("/"), "the page was not loaded anew")
}
