// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package machine

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// On a system whose account of its machine this package does not read,
// nothing is said of the machine: no number stands where none was read.
func TestRead_OnASystemThatIsNotRead(t *testing.T) {
	got, err := Read(t.TempDir())
	require.ErrorIs(t, err, ErrNotRead)
	require.Equal(t, Resources{}, got)
}
