// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package sentinel

import (
	"errors"
	"fmt"
	"syscall"
)

// guardedAttrs are the extended attributes a path wire reads on Linux:
// those that say what a file may do as another user and who may change it,
// beside its mode and its owner. A capability on a binary is a setuid bit
// under another name, and an access-control list gives a path to a user
// its mode does not name. Other attributes — a label, a digest the system
// keeps for itself, an application's own — are not what a path is to the
// sentinel; a probe watches those where they matter (ProbeWire).
var guardedAttrs = []string{"security.capability", "system.posix_acl_access", "system.posix_acl_default"}

// maxAttrBytes bounds one attribute as a wire reads it: the kernel's own
// bound on a value.
const maxAttrBytes = 64 << 10

// attrsOf is what the guarded attributes of a path say, each by its name
// and its bytes, in the order of guardedAttrs: nothing where none is set.
// The path is no symlink: an attribute is read through one.
var attrsOf = func(path string) (string, error) {
	out := ""
	for _, name := range guardedAttrs {
		value, err := readAttr(path, name)
		switch {
		case errors.Is(err, syscall.ENODATA), errors.Is(err, syscall.ENOTSUP):
			// Not set on this path, or a filesystem that keeps none of the
			// kind: either way the path has none.
			continue
		case err != nil:
			return "", fmt.Errorf("sentinel: the attribute %s of %s: %w", name, path, err)
		}
		out += fmt.Sprintf("%s=%x;", name, value)
	}
	return out, nil
}

// readAttr reads one extended attribute of a path whole, as the system
// keeps it.
var readAttr = func(path, name string) ([]byte, error) {
	buf := make([]byte, 256)
	for {
		n, err := syscall.Getxattr(path, name, buf)
		switch {
		case err == nil:
			return buf[:n], nil
		case errors.Is(err, syscall.ERANGE) && len(buf) < maxAttrBytes:
			buf = make([]byte, min(4*len(buf), maxAttrBytes))
		default:
			return nil, err
		}
	}
}
