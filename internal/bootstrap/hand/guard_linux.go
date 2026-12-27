// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package hand

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
)

// prSetChildSubreaper is prctl(2)'s PR_SET_CHILD_SUBREAPER.
const prSetChildSubreaper = 36

// adopts has every process below the guard that loses its parent come to the
// guard, and not to the system's first process.
func adopts() error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); errno != 0 {
		return os.NewSyscallError("prctl", errno)
	}
	return nil
}

// guarded starts the command as the leader of a group of its own, and has the
// system kill it should its guard be gone.
func guarded() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

// killsOnce kills every process below the guard.
func killsOnce(int) {
	for p := range below(os.Getpid()) {
		_ = syscall.Kill(p, syscall.SIGKILL)
	}
}

// asksStrays asks the processes below the guard that are not in the group of
// the command's process, pid, to stop.
func asksStrays(pid int) {
	for p, group := range below(os.Getpid()) {
		if group != pid {
			_ = syscall.Kill(p, syscall.SIGTERM)
		}
	}
}

// below is the group of each process that top started, and of those these
// started.
func below(top int) map[int]int {
	entries, _ := os.ReadDir("/proc") // it is there: the guard was started from it
	parent, group := map[int]int{}, map[int]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue // it has ended since
		}
		// "pid (name) state parent group …": the name may hold a space, and a
		// bracket.
		f := bytes.Fields(raw[bytes.LastIndexByte(raw, ')')+1:])
		if len(f) < 3 {
			continue
		}
		parent[pid], _ = strconv.Atoi(string(f[1]))
		group[pid], _ = strconv.Atoi(string(f[2]))
	}
	for pid := range group {
		at := parent[pid]
		for steps := 0; at != top && at != 0 && steps < len(parent); steps++ {
			at = parent[at]
		}
		if at != top {
			delete(group, pid)
		}
	}
	return group
}

// outlives waits for what of the command's group outlives the guard's
// children: nothing does, for whatever loses its parent comes to the guard.
func outlives(int) {}
