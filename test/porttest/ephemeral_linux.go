// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package porttest

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ephemeral is the range of ports the kernel hands out for port 0, as this
// machine has it set.
func ephemeral() (lo, hi int, err error) {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %w", err)
	}
	f := strings.Fields(string(raw))
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %q", raw)
	}
	if lo, err = strconv.Atoi(f[0]); err == nil {
		hi, err = strconv.Atoi(f[1])
	}
	if err != nil || lo > hi {
		return 0, 0, fmt.Errorf("the range of ports the kernel hands out: %q", raw)
	}
	return lo, hi, nil
}
