// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package durable

import (
	"errors"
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
	require.EqualError(t, err, "write "+filepath.Join(dir, ".replace-*")+": file too large")
	got, err := os.ReadFile(key)
	require.NoError(t, err)
	require.Equal(t, "the key", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	require.ErrorIs(t, syncDir(filepath.Join(dir, "absent")), fs.ErrNotExist)
	require.False(t, unsynced(err))
}

func unsynced(err error) bool {
	var is *Unsynced
	return errors.As(err, &is)
}

// A directory that takes a file, and that cannot be opened to be synced: the file
// has its name, and the error says which of the two it is.
func TestKeep_WhereTheNameIsNotKnownToBeKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory whatever its mode")
	}
	dir := t.TempDir()
	list := filepath.Join(dir, "list")
	require.NoError(t, Replace(list, []byte("before"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o300))
	err := Replace(list, []byte("after"), 0o600)
	require.NoError(t, os.Chmod(dir, 0o700))
	require.True(t, unsynced(err))
	require.ErrorIs(t, err, fs.ErrPermission)
	require.ErrorContains(t, err, "the file is in its place, and a power cut may undo that: open "+dir)
	got, err := os.ReadFile(list)
	require.NoError(t, err)
	require.Equal(t, "after", string(got))

	require.NoError(t, os.Chmod(dir, 0o500))
	err = Replace(list, []byte("no more"), 0o600)
	require.NoError(t, os.Chmod(dir, 0o700))
	require.ErrorIs(t, err, fs.ErrPermission)
	require.False(t, unsynced(err))
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, left, 1)

	require.NoError(t, os.Mkdir(filepath.Join(dir, "taken"), 0o700))
	err = Replace(filepath.Join(dir, "taken"), nil, 0o600)
	require.Error(t, err)
	require.False(t, unsynced(err), "a name that it did not get")
}
