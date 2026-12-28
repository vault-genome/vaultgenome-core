// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package hand

import (
	"errors"
	"syscall"
	"time"
)

// Where the hand runs for its tests alone, a guard holds what is in the group
// of the command's process, and no more.

func adopts(uintptr) error { return nil }

func session() int { return 0 }

func guarded() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// processes are the system's, whose list is not read here.
var processes = func(func(pid int, p process)) error { return errors.ErrUnsupported }

// outlives waits for the group of the command's process, pid, to be empty.
func outlives(pid int) {
	for !errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) {
		time.Sleep(5 * time.Millisecond)
	}
}
