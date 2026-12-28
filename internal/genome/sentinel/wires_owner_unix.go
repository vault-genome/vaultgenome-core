// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"errors"
	"io/fs"
	"syscall"
)

// systemOwner is who a path belongs to, as the system keeps it.
func systemOwner(info fs.FileInfo) (uid, gid uint32, err error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("sentinel: this system does not say who owns a path")
	}
	return st.Uid, st.Gid, nil
}
