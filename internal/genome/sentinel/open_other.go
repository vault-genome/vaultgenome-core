// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix && !windows

package sentinel

import "os"

// openToRead opens the file at path for reading. No system the vault runs
// on is one of these: here what it opens is held by readBounded to being a
// regular file within its bound, and nothing more.
func openToRead(path string) (*os.File, error) { return os.Open(path) }

// isLink is false here.
func isLink(error) bool { return false }
