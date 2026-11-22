// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package porttest

import (
	"fmt"
	"syscall"
)

// ephemeral is the range of ports the kernel hands out for port 0, as this
// machine has it set.
func ephemeral() (lo, hi int, err error) {
	first, err := syscall.SysctlUint32("net.inet.ip.portrange.first")
	if err != nil {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %w", err)
	}
	last, err := syscall.SysctlUint32("net.inet.ip.portrange.last")
	if err != nil {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %w", err)
	}
	if first > last {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %d-%d", first, last)
	}
	return int(first), int(last), nil
}
