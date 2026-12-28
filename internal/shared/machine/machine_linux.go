// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package machine

import (
	"fmt"
	"syscall"
)

// Read reads what this machine has, with the room of the file system dir
// stands on.
func Read(dir string) (Resources, error) {
	return read("/", dir, room)
}

// room is the size of the file system dir stands on, and what of it a
// program that is not the administrator's may still write (statfs(2)).
func room(dir string) (total, free uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, fmt.Errorf("machine: the room under %s: %w", dir, err)
	}
	return roomIn(dir, int64(st.Frsize), int64(st.Bsize), st.Blocks, st.Bavail)
}
