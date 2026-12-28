// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package machine

// Read reads what this machine has, with the room of the file system dir
// stands on. This system's account of its machine is not one this package
// reads: ErrNotRead.
func Read(string) (Resources, error) {
	return Resources{}, ErrNotRead
}
