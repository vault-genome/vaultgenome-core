// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !darwin && !linux

package porttest

import (
	"errors"
	"runtime"
)

// ephemeral is the range of ports the kernel hands out for port 0: not
// known on this system, and a port is not given out on a guess.
func ephemeral() (lo, hi int, err error) {
	return 0, 0, errors.New("the range of ports the kernel hands out for port 0 is not known on " + runtime.GOOS)
}
