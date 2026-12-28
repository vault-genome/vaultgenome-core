// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A file that has a number for its name until it gets its own is told by what
// every such file is called, whichever step failed, whoever says so, and with
// whatever else; another file, by its name.
func TestUnnumbered(t *testing.T) {
	const pattern = ".*$1-*.part"
	at := func(op, path string, why error) error { return &fs.PathError{Op: op, Path: path, Err: why} }
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"it is not made":                 {at("open", "/var/lib/.*$1-1234.part", syscall.EACCES), "open /var/lib/.*$1-*.part: permission denied"},
		"nor where nobody says where":    {at("open", "./.*$1-1234.part", syscall.EACCES), "open ./.*$1-*.part: permission denied"},
		"two things went wrong":          {errors.Join(at("sync", "/var/lib/.*$1-5.part", syscall.EIO), at("close", "/var/lib/.*$1-5.part", syscall.EIO)), "sync /var/lib/.*$1-*.part: input/output error\nclose /var/lib/.*$1-*.part: input/output error"},
		"it does not get its name":       {&os.LinkError{Op: "rename", Old: "/var/lib/.*$1-5.part", New: "/var/lib/key", Err: syscall.EACCES}, "rename /var/lib/.*$1-*.part /var/lib/key: permission denied"},
		"a file in it, in others' words": {errors.New("ERROR: no room for /tmp/.*$1-0.part/quote.msg"), "ERROR: no room for /tmp/.*$1-*.part/quote.msg"},
		"its directory":                  {at("open", "/var/lib", syscall.EACCES), "open /var/lib: permission denied"},
		"one that begins as it does":     {at("open", "/var/lib/.*$1-5", syscall.EACCES), "open /var/lib/.*$1-5: permission denied"},
		"one that ends as it does":       {at("open", "/var/lib/5.part", syscall.EACCES), "open /var/lib/5.part: permission denied"},
		"one that almost does":           {at("open", "/var/lib/.*$1-5part", syscall.EACCES), "open /var/lib/.*$1-5part: permission denied"},
		"one with another sign there":    {at("open", "/var/lib/.*$1-5_part", syscall.EACCES), "open /var/lib/.*$1-5_part: permission denied"},
		"one with no number":             {at("open", "/var/lib/.*$1-a.part", syscall.EACCES), "open /var/lib/.*$1-a.part: permission denied"},
	} {
		err := shared_errors.Unnumbered(tc.err, pattern)
		if got := err.Error(); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: it is another error now", name)
		}
	}
	if err := shared_errors.Unnumbered(nil, pattern); err != nil {
		t.Errorf("of nothing that failed: %v", err)
	}
}

// Of a connection the port that this host had for it is left out, and nothing else.
func TestUnported(t *testing.T) {
	for said, want := range map[string]string{
		"read tcp 10.0.0.2:51234->10.0.0.3:8443: read: connection reset by peer":            "read tcp 10.0.0.2->10.0.0.3:8443: read: connection reset by peer",
		"write tcp [fd00::2]:9->[fd00::3]:8443: broken pipe; read udp [::1]:8->[::1]:53: x": "write tcp [fd00::2]->[fd00::3]:8443: broken pipe; read udp [::1]->[::1]:53: x",
		"dial tcp 10.0.0.3:8443: connect: connection refused":                               "dial tcp 10.0.0.3:8443: connect: connection refused",
		"generation 3 -> 4: a->b": "generation 3 -> 4: a->b",
	} {
		if got := shared_errors.Unported(said); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Whoever is at the other end is told of such a file as of any other: by its last
// word, wherever it lies, and without what is for this host alone.
func TestForPeer_OfAFileWithoutItsNumber(t *testing.T) {
	const kept = " (of /srv/acme models/.replace-7, written before)"
	err := fmt.Errorf("the list: %w", shared_errors.Unnumbered(shared_errors.Aside(&fs.PathError{Op: "write", Path: "/srv/acme models/.replace-7", Err: syscall.ENOSPC}, kept), ".replace-*"))
	if got, want := err.Error(), "the list: write /srv/acme models/.replace-*: no space left on device (of /srv/acme models/.replace-*, written before)"; got != want {
		t.Errorf("this host's own log: %q, want %q", got, want)
	}
	if got, want := shared_errors.ForPeer(err), "the list: write .replace-*: no space left on device"; got != want {
		t.Errorf("the other end: %q, want %q", got, want)
	}
}
