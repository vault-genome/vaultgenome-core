// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package sentinel

import (
	"errors"
	"io/fs"
)

// systemOwner says, on a system that keeps no user and group of a path,
// that it does not say who owns one: a path wire is not armed there.
func systemOwner(fs.FileInfo) (uid, gid uint32, err error) {
	return 0, 0, errors.New("sentinel: this system does not say who owns a path")
}
