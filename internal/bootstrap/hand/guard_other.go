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

func adopts() error { return nil }

func guarded() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func killsOnce(pid int) { _ = syscall.Kill(-pid, syscall.SIGKILL) }

func asksStrays(int) {}

// outlives waits for the group of the command's process, pid, to be empty.
func outlives(pid int) {
	for !errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) {
		time.Sleep(5 * time.Millisecond)
	}
}
