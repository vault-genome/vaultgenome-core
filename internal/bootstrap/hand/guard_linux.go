// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package hand

import (
	"os"
	"syscall"
)

// prSetChildSubreaper is prctl(2)'s PR_SET_CHILD_SUBREAPER.
const prSetChildSubreaper = 36

// adopts has every process below this one that loses its parent come to it, and
// not to the system's first process; or, with 0, no longer.
func adopts(yes uintptr) error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetChildSubreaper, yes, 0, 0, 0, 0); errno != 0 {
		return os.NewSyscallError("prctl", errno)
	}
	return nil
}

// session is this process's own.
func session() int {
	id, _, _ := syscall.RawSyscall(syscall.SYS_GETSID, 0, 0, 0)
	return int(id)
}

// guarded starts the command as the leader of a group of its own, and has the
// system kill it should its guard be gone.
func guarded() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

// processes are the system's.
var processes = func(found func(pid int, p process)) error { return listed("/proc", found) }

// outlives waits for what of the command's group outlives the guard's
// children: nothing does, for whatever loses its parent comes to the guard.
func outlives(int) {}
