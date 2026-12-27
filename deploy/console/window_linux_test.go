// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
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
