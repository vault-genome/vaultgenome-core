// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package durable

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Replace puts the new bytes in place of the old in one rename, with the mode
// asked for whatever the old file's was, and leaves no temporary file
// beside; a path whose directory is missing, or that is a directory itself,
// is refused and nothing is written over.
func TestReplace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	only := func(names ...string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		var there []string
		for _, e := range entries {
			there = append(there, e.Name())
		}
		require.ElementsMatch(t, names, there, "no temporary file is left")
	}
	is := func(path, data string, mode fs.FileMode) {
		t.Helper()
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, data, string(got))
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, mode, info.Mode().Perm())
	}

	key := filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(key, []byte("the old key, and longer"), 0o644))
	require.NoError(t, Replace(key, []byte("the new"), 0o600))
	is(key, "the new", 0o600)
	list := filepath.Join(dir, "list")
	require.NoError(t, Replace(list, []byte("a list"), 0o644))
	is(list, "a list", 0o644)
	only("key", "list")

	err := Replace(filepath.Join(dir, "absent", "key"), []byte("x"), 0o600)
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.ErrorContains(t, err, "open "+filepath.Join(dir, "absent", ".replace-*")+": ", "and not by a number, another at each try")
	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0o700))
	require.ErrorContains(t, Replace(sub, []byte("x"), 0o600), "rename "+filepath.Join(dir, ".replace-*")+" "+sub+": ")
	info, err := os.Stat(sub)
	require.NoError(t, err)
	require.True(t, info.IsDir(), "the directory is still a directory")
	only("key", "list", "sub")

	// Keep gives a file that is written its name, over another's too, and
	// closes it either way; one it could not give a name is left as it was,
	// and one that it cannot be sure of gets none.
	came := func() *os.File {
		f, err := os.CreateTemp(dir, ".came-*")
		require.NoError(t, err)
		_, err = f.WriteString("came whole")
		require.NoError(t, err)
		return f
	}
	f := came()
	require.NoError(t, Keep(f, key))
	is(key, "came whole", 0o600)
	require.ErrorIs(t, f.Close(), os.ErrClosed)
	only("key", "list", "sub")
	f = came()
	require.Error(t, Keep(f, sub))
	require.ErrorIs(t, f.Close(), os.ErrClosed)
	is(f.Name(), "came whole", 0o600)
	require.ErrorIs(t, Keep(f, list), os.ErrClosed)
	is(list, "a list", 0o644)
}
