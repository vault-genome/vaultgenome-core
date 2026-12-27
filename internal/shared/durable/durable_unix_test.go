// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package durable

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// Where the disk takes a part of a file and no more, the name has what it
// had, and the part is not left beside it. The system's own limit on a
// file's size stands for the disk: a write that goes over it is cut short
// there and fails.
func TestReplace_WhereTheDiskTakesAPart(t *testing.T) { // not beside others: the limit is the whole program's
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	require.NoError(t, Replace(key, []byte("the key"), 0o600))
	var was syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was))
	most := was
	most.Cur = 4096
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &most))
	err := Replace(key, make([]byte, 3*4096), 0o600)
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was))
	require.ErrorIs(t, err, syscall.EFBIG)
	got, err := os.ReadFile(key)
	require.NoError(t, err)
	require.Equal(t, "the key", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	require.ErrorIs(t, syncDir(filepath.Join(dir, "absent")), fs.ErrNotExist)
}
