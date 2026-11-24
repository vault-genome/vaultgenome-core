// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The mode a path wire sees is the permission bits with the setuid, setgid
// and sticky bits, numbered as chmod numbers them: each of the three makes
// another number of the same permissions.
func TestAPathWiresModeHasTheSetuidSetgidAndStickyBits(t *testing.T) {
	for mode, want := range map[fs.FileMode]uint32{
		0o644:                  0o644,
		0o755 | fs.ModeSetuid:  0o4755,
		0o755 | fs.ModeSetgid:  0o2755,
		0o777:                  0o777,
		0o777 | fs.ModeSticky:  0o1777,
		0o750 | fs.ModeDir:     0o750,
		0o755 | fs.ModeSymlink: 0o755,
		0o755 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky: 0o7755,
	} {
		if got := modeBits(mode); got != want {
			t.Errorf("the bits of %v are %o, want %o", mode, got, want)
		}
	}
}

// A path wire sees who a path belongs to. A file given to another user, or
// to another group, with every byte and every bit as it was, is no longer
// what it was: who may change it has changed. A system that does not say
// who owns a path is one a wire is not armed on.
func TestAPathWireSeesWhoAPathBelongsTo(t *testing.T) {
	said := ownerOf
	defer func() { ownerOf = said }()
	// The file, the directory and the symlink of a watched tree, each given
	// to another user, then to another group.
	for _, entry := range []string{"a", "sub", "link", "."} {
		for what, give := range map[string]func(uid, gid uint32) (uint32, uint32){
			"another user":  func(uid, gid uint32) (uint32, uint32) { return uid + 1, gid },
			"another group": func(uid, gid uint32) (uint32, uint32) { return uid, gid + 1 },
		} {
			dir := filepath.Join(t.TempDir(), "watched")
			must(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
			write(t, filepath.Join(dir, "a"), "original")
			must(t, os.Symlink("/target", filepath.Join(dir, "link")))
			ownerOf = said
			w := &PathWire{Path: dir}
			must(t, w.Arm())
			if trip := w.Check(); trip != nil {
				t.Fatalf("%s to %s: the untouched tree tripped: %+v", entry, what, trip)
			}
			given, err := os.Lstat(filepath.Join(dir, entry))
			must(t, err)
			ownerOf = func(info fs.FileInfo) (uint32, uint32, error) {
				uid, gid, err := said(info)
				if err == nil && os.SameFile(info, given) {
					uid, gid = give(uid, gid)
				}
				return uid, gid, err
			}
			if trip := w.Check(); trip == nil || trip.Got == w.baseline {
				t.Fatalf("%s given to %s: not seen (%+v)", entry, what, trip)
			}
		}
	}
	// A single file, watched by itself.
	file := filepath.Join(t.TempDir(), "f")
	write(t, file, "x")
	ownerOf = said
	w := &PathWire{Path: file}
	must(t, w.Arm())
	ownerOf = func(info fs.FileInfo) (uint32, uint32, error) {
		uid, gid, err := said(info)
		return uid + 1, gid, err
	}
	if trip := w.Check(); trip == nil {
		t.Fatal("a watched file given to another user: not seen")
	}
	// Where the system does not say who owns a path, a wire is not armed,
	// and one that was armed fires.
	ownerOf = func(fs.FileInfo) (uint32, uint32, error) {
		return 0, 0, errors.New("this system does not say who owns a path")
	}
	if err := (&PathWire{Path: file}).Arm(); err == nil || !strings.Contains(err.Error(), "does not say who owns a path") {
		t.Fatalf("a wire armed where nobody says who owns a path: %v", err)
	}
	if trip := w.Check(); trip == nil || trip.Got != "unreadable" {
		t.Fatalf("a wire checked where nobody says who owns a path: %+v", trip)
	}
}
