// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"errors"
	"os"
	"syscall"
)

// openToRead opens the file at path for reading as it is there: a link
// there is not followed (O_NOFOLLOW: the open fails, isLink), and a FIFO
// put there does not hold the reader until something writes to it
// (O_NONBLOCK; readBounded refuses what it opened, for it is not a regular
// file). On a regular file O_NONBLOCK changes nothing.
func openToRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// isLink says whether openToRead met a link at the name: ELOOP, and
// EMLINK on the systems that answer a link so.
func isLink(err error) bool { return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) }
