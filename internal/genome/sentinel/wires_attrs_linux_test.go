// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package sentinel

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// accessList is a POSIX access-control list as the system keeps it in
// system.posix_acl_access: the owner, one named user, the group, the mask
// and the others, with the permissions a file of mode 0644 has and the
// named user reading. Set on such a file it changes no bit of its mode.
func accessList(uid uint32) []byte {
	const none = 0xffffffff
	out := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{{0x01, 6, none}, {0x02, 4, uid}, {0x04, 4, none}, {0x10, 4, none}, {0x20, 4, none}} {
		out = binary.LittleEndian.AppendUint16(out, e.tag)
		out = binary.LittleEndian.AppendUint16(out, e.perm)
		out = binary.LittleEndian.AppendUint32(out, e.id)
	}
	return out
}

// On Linux a path wire reads a path's capabilities and its access-control
// lists from the system. An access-control list that gives a watched
// credential to another user — its mode, its owner and every byte as they
// were — fires; taken off again, the path is what was armed. An attribute
// of another kind is not what a wire watches.
func TestAPathWireSeesAnAccessControlListOnLinux(t *testing.T) {
	for _, what := range []string{"a file", "a directory"} {
		path := filepath.Join(t.TempDir(), "credential")
		name := "system.posix_acl_access"
		if what == "a directory" {
			must(t, os.Mkdir(path, 0o755))
			name = "system.posix_acl_default"
		} else {
			must(t, os.WriteFile(path, []byte("a secret"), 0o644))
		}
		before, err := os.Stat(path)
		must(t, err)
		w := &PathWire{Path: path}
		must(t, w.Arm())
		if has, err := attrsOf(path); err != nil || has != "" {
			t.Fatalf("%s as it was made has the attributes %q: %v", what, has, err)
		}
		list := accessList(uint32(os.Getuid()) + 1)
		if what == "a directory" {
			// The default list of a directory with the permissions of 0755.
			list = accessList(uint32(os.Getuid()) + 1)
			list[4+2], list[4+8+8+2], list[4+8+8+8+2], list[4+8+8+8+8+2] = 7, 5, 5, 5
		}
		err = syscall.Setxattr(path, name, list, 0)
		if errors.Is(err, syscall.ENOTSUP) {
			t.Skipf("the filesystem of %s keeps no access-control lists", path)
		}
		must(t, err)
		after, err := os.Stat(path)
		must(t, err)
		if after.Mode() != before.Mode() {
			t.Fatalf("the list changed the mode of %s from %v to %v: the test would not be of the list", what, before.Mode(), after.Mode())
		}
		if has, err := attrsOf(path); err != nil || !strings.HasPrefix(has, name+"=02000000") {
			t.Fatalf("the attributes of %s with the list: %q, %v", what, has, err)
		}
		if trip := w.Check(); trip == nil || trip.Got == w.baseline {
			t.Fatalf("%s was given to another user by an access-control list: not seen (%+v)", what, trip)
		}
		must(t, syscall.Removexattr(path, name))
		if trip := w.Check(); trip != nil {
			t.Fatalf("the list taken off %s again, the wire fired: %+v", what, trip)
		}
		// An attribute of the user's own is none of the guarded ones. Where
		// the filesystem keeps none, there is nothing to show.
		if err := syscall.Setxattr(path, "user.note", []byte("nothing a wire watches"), 0); err == nil {
			if trip := w.Check(); trip != nil {
				t.Fatalf("an attribute of the user's own on %s fired the wire: %+v", what, trip)
			}
		}
	}
	// An attribute longer than the first read takes is read whole.
	file := filepath.Join(t.TempDir(), "long")
	must(t, os.WriteFile(file, nil, 0o644))
	long := make([]byte, 3000)
	for i := range long {
		long[i] = byte(i)
	}
	if err := syscall.Setxattr(file, "user.long", long, 0); err != nil {
		t.Skipf("the filesystem of %s keeps no attribute of the user's: %v", file, err)
	}
	got, err := readAttr(file, "user.long")
	if err != nil || string(got) != string(long) {
		t.Fatalf("an attribute of %d bytes was read as %d: %v", len(long), len(got), err)
	}
	if _, err := readAttr(file, "user.none"); !errors.Is(err, syscall.ENODATA) {
		t.Fatalf("an attribute that is not set: %v", err)
	}
}

// The attributes a path wire asks the system for are a file's capabilities
// and its two access-control lists, by the names the kernel keeps them
// under. One that is not set, and a filesystem that keeps none of the kind,
// is a path that has none; any other answer is an attribute that cannot be
// read, and the path is not hashed without it.
func TestAPathWireAsksForCapabilitiesAndAccessLists(t *testing.T) {
	read := readAttr
	defer func() { readAttr = read }()
	var asked []string
	answers := map[string]error{}
	values := map[string][]byte{}
	readAttr = func(path, name string) ([]byte, error) {
		asked = append(asked, name)
		if err, ok := answers[name]; ok {
			return nil, err
		}
		if v, ok := values[name]; ok {
			return v, nil
		}
		return nil, syscall.ENODATA
	}
	has, err := attrsOf("/a/watched/binary")
	if err != nil || has != "" || strings.Join(asked, " ") != "security.capability system.posix_acl_access system.posix_acl_default" {
		t.Fatalf("a path with no attribute: %q, %v; asked for %v", has, err, asked)
	}
	// A capability on the binary; the filesystem keeps no access-control
	// lists.
	values["security.capability"] = []byte{1, 0, 0, 2, 0x20}
	answers["system.posix_acl_access"], answers["system.posix_acl_default"] = syscall.ENOTSUP, syscall.EOPNOTSUPP
	if has, err := attrsOf("/a/watched/binary"); err != nil || has != "security.capability=0100000220;" {
		t.Fatalf("a binary with a capability: %q, %v", has, err)
	}
	// Each of the three, where it is set.
	answers = map[string]error{}
	values["system.posix_acl_access"], values["system.posix_acl_default"] = []byte{2, 0, 0, 0}, []byte{2, 0, 0, 1}
	if has, err := attrsOf("/a/watched/directory"); err != nil || has != "security.capability=0100000220;system.posix_acl_access=02000000;system.posix_acl_default=02000001;" {
		t.Fatalf("a path with all three: %q, %v", has, err)
	}
	// An attribute that cannot be read.
	for _, name := range []string{"security.capability", "system.posix_acl_access", "system.posix_acl_default"} {
		answers = map[string]error{name: syscall.EIO}
		if has, err := attrsOf("/a/watched/binary"); err == nil || !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "the attribute "+name+" of /a/watched/binary") {
			t.Fatalf("%s cannot be read: %q, %v", name, has, err)
		}
	}
}
