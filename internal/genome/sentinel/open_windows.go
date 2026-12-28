// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build windows

package sentinel

import (
	"os"
	"syscall"
)

// openToRead opens the file at path for reading as it is there: a link
// there — a reparse point — is opened as itself and not as what it points
// to (FILE_FLAG_OPEN_REPARSE_POINT), and readBounded refuses it, for it is
// not a regular file.
func openToRead(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// isLink is false here: a link is opened as itself, and its stat refuses
// it.
func isLink(error) bool { return false }
