// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package porttest

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lock takes the lock on a port's file, if no process holds it: false when
// one does. The lock is the open file's, and goes when it is closed — at
// the latest when the process ends, however it ends.
func lock(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("the lock of a port: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("the lock of a port: %w", err)
	}
	return f, true, nil
}
