// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Page is an operator's page, for the tests of a package two directories
// below the module's root.
func Page(t testing.TB, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "operator", name))
	must(t, err)
	return string(raw)
}

// PageBlock is the one block of a page in that language that holds all of
// has: what the page has the operator write or run.
func PageBlock(t testing.TB, page, language string, has ...string) string {
	t.Helper()
	var found []string
	for i, part := range strings.Split(page, "\n```") {
		block, in := strings.CutPrefix(part, language+"\n")
		if i == 0 || !in {
			continue
		}
		all := true
		for _, h := range has {
			all = all && strings.Contains(block, h)
		}
		if all {
			found = append(found, block)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the page has %d blocks of %s that hold %q; the test reads the one", len(found), language, has)
	}
	return found[0]
}

// PageCommand is the one command of a page's block that begins so, as a
// shell under env splits it: the words after its beginning.
func PageCommand(t testing.TB, block, begins string, env ...string) []string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(strings.ReplaceAll(block, "\\\n", " "), "\n") {
		if after, ok := strings.CutPrefix(line, begins+" "); ok {
			found = append(found, after)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the block has %d commands that begin %q; the test reads the one", len(found), begins)
	}
	cmd := exec.Command("sh", "-c", `for word in `+found[0]+`; do printf '%s\0' "$word"; done`)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	must(t, err)
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}
