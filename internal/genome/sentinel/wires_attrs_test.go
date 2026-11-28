// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What a path may do as another user, and who may change it, is said by
// extended attributes as well as by its mode and its owner: a capability
// given to a watched binary is a setuid bit under another name, and an
// access-control list gives a watched credential, or a watched directory,
// to a user its mode does not name. A path wire fires on each, with every
// byte, every bit and the owner as they were. It reads no attribute through
// a symlink — that would be the attribute of what the link names —, and
// where an attribute cannot be read it is not armed.
//
// The attributes are read by attrsOf, which on Linux asks the system
// (wires_attrs_linux_test.go holds it to a real access-control list); here
// the test says what a path has.
func TestAPathWireSeesWhatAnAttributeGivesAPath(t *testing.T) {
	read := attrsOf
	defer func() { attrsOf = read }()
	for _, entry := range []string{"a", "sub", "."} {
		dir := filepath.Join(t.TempDir(), "watched")
		must(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
		write(t, filepath.Join(dir, "a"), "original")
		must(t, os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "link")))
		var asked []string
		given := ""
		attrsOf = func(path string) (string, error) {
			asked = append(asked, path)
			has, err := read(path)
			if path == given {
				has += "security.capability=0100000200200000000000000000000000000000;"
			}
			return has, err
		}
		w := &PathWire{Path: dir}
		must(t, w.Arm())
		if trip := w.Check(); trip != nil {
			t.Fatalf("the untouched tree tripped: %+v", trip)
		}
		for _, want := range []string{dir, filepath.Join(dir, "a"), filepath.Join(dir, "sub")} {
			if !slices.Contains(asked, want) {
				t.Fatalf("the attributes of %s were not read: %v", want, asked)
			}
		}
		if slices.Contains(asked, filepath.Join(dir, "link")) {
			t.Fatalf("an attribute was read through a symlink: %v", asked)
		}
		given = filepath.Join(dir, entry)
		if trip := w.Check(); trip == nil || trip.Got == w.baseline {
			t.Fatalf("%s was given a capability: not seen (%+v)", given, trip)
		}
		given = ""
		if trip := w.Check(); trip != nil {
			t.Fatalf("the attribute gone again, the tree tripped: %+v", trip)
		}
	}
	// A single watched file.
	file := filepath.Join(t.TempDir(), "credential")
	write(t, file, "x")
	attrsOf = read
	w := &PathWire{Path: file}
	must(t, w.Arm())
	attrsOf = func(path string) (string, error) {
		has, err := read(path)
		return has + "system.posix_acl_access=0200000001000600ffffffff;", err
	}
	if trip := w.Check(); trip == nil {
		t.Fatal("a watched file was given an access-control list: not seen")
	}
	// An attribute that cannot be read.
	attrsOf = func(path string) (string, error) {
		return "", errors.New("sentinel: the attribute security.capability of " + path + ": input/output error")
	}
	if err := (&PathWire{Path: file}).Arm(); err == nil || !strings.Contains(err.Error(), "the attribute security.capability of") {
		t.Fatalf("a wire armed on a path whose attributes cannot be read: %v", err)
	}
	if trip := w.Check(); trip == nil || trip.Got != "unreadable" {
		t.Fatalf("a wire checked on a path whose attributes cannot be read: %+v", trip)
	}
}
