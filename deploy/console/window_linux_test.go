// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window

package console

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// As by a person who clicks once too often.
func runs(t *testing.T, app, home, pass string) {
	t.Helper()
	for range 2 {
		cmd := exec.Command(app, "--data-dir", home, pass)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Start())
		go func() { _ = cmd.Wait() }()
	}
}

// By the package's own word that such a file is this application's, and by its
// name in a terminal.
func opens(app string) [][]string { return [][]string{{"gio", "open"}, {app}} }

func windowOf(home string) int { return process("vault-genome --data-dir " + home) }

var engine = []func(window int) []int{func(window int) (of []int) {
	said, _ := exec.Command("pgrep", "-P", strconv.Itoa(window), "-f", "WebKitWebProcess").Output()
	for _, line := range strings.Fields(string(said)) {
		pid, _ := strconv.Atoi(line)
		of = append(of, pid)
	}
	return of
}}
