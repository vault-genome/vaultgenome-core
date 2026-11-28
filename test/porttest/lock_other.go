// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package porttest

import (
	"errors"
	"os"
	"runtime"
)

// lock has no lock here that another process sees, and a port held by
// this process alone is the port the kernel hands out again: none is
// given out.
func lock(string) (*os.File, bool, error) {
	return nil, false, errors.New("no lock that another process sees on " + runtime.GOOS + ": porttest gives out no port here")
}
