// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sharekeys

import (
	"os"
	"path/filepath"
	"testing"
)

// notNames are names that are not the plain name of a file in its folder:
// what a store names some of its files by comes from elsewhere — a key ID,
// a tag, a digest, the name the configuration gives a file —, and none of
// these may take a write or a wipe out of the store's folder, or onto the
// folder itself (CodeQL's path injection, PR #235, 2026-11-28).
var notNames = []string{"", ".", "..", "../outside", "../../outside", "a/b", "a\\b", "x/../outside", "/outside"}

// plainNames are the plain names of files, ".." in them or not: each is a
// file in its folder.
var plainNames = []string{"plain.json", "..hidden", "a..b"}

// WriteFile and WipeIn refuse each name that is not one, and touch
// nothing: the file beside the store's folder stays as it was, and no file
// is made beside it or in it. A plain name is written and wiped in the
// folder as before.
func TestWriteFileAndWipeIn_RefuseWhatIsNotAName(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "store")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("not the store's"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range notNames {
		if err := WriteFile(dir, name, []byte("x"), false); err == nil {
			t.Errorf("WriteFile(%q) was not refused", name)
		}
		if err := WipeIn(dir, name); err == nil {
			t.Errorf("WipeIn(%q) was not refused", name)
		}
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "not the store's" {
		t.Errorf("the file beside the store after the refused names: %q, %v", raw, err)
	}
	for _, at := range []string{root, dir} {
		entries, err := os.ReadDir(at)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if at == root && (e.Name() == "store" || e.Name() == "outside") {
				continue
			}
			t.Errorf("a refused name left %s in %s", e.Name(), filepath.Base(at))
		}
	}
	for _, name := range plainNames {
		if err := WriteFile(dir, name, []byte("{}\n"), true); err != nil {
			t.Fatalf("the plain name %q: %v", name, err)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(raw) != "{}\n" {
			t.Fatalf("the file of the plain name %q: %q, %v", name, raw, err)
		}
		if err := WipeIn(dir, name); err != nil {
			t.Fatalf("wipe the plain name %q: %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("the file of the plain name %q after its wipe: %v", name, err)
		}
	}
}
