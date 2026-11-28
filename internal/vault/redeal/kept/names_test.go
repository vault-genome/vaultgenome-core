// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kept

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The functions of this package that touch the disk refuse a name that is
// not the plain name of a file in its folder — some of a re-dealing's
// names are made of what came from elsewhere (a dealer's place, a key ID,
// a tag, a digest) —, and touch nothing for it: a read, a look and a
// removal outside the store's folder, or of the folder itself, are refused
// alike (CodeQL's path injection, PR #235, 2026-11-28). A plain name, ".."
// in it or not, is read, looked at and removed in the folder as before.
func TestKept_TheDiskIsTouchedByPlainNamesAlone(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "store")
	require.NoError(t, os.Mkdir(dir, 0o700))
	outside := filepath.Join(root, "outside")
	require.NoError(t, os.WriteFile(outside, []byte("not the store's"), 0o600))
	for _, name := range []string{"", ".", "..", "../outside", "../../outside", "a/b", "a\\b", "x/../outside", "/outside"} {
		_, err := readIn(dir, name, 1<<10)
		require.Error(t, err, "readIn(%q)", name)
		_, err = existsIn(dir, name)
		require.Error(t, err, "existsIn(%q)", name)
		_, err = lstatIn(dir, name)
		require.Error(t, err, "lstatIn(%q)", name)
		require.Error(t, removeIn(dir, name), "removeIn(%q)", name)
	}
	raw, err := os.ReadFile(outside)
	require.NoError(t, err, "a refused name removed the file beside the store")
	require.Equal(t, "not the store's", string(raw))
	_, err = os.Stat(dir)
	require.NoError(t, err, "a refused name removed the store's folder")

	for _, name := range []string{"plain.json", "..hidden", "a..b"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600))
		raw, err = readIn(dir, name, 1<<10)
		require.NoError(t, err, name)
		require.Equal(t, "{}\n", string(raw), name)
		there, err := existsIn(dir, name)
		require.NoError(t, err, name)
		require.True(t, there, name)
		_, err = lstatIn(dir, name)
		require.NoError(t, err, name)
		require.NoError(t, removeIn(dir, name), name)
		there, err = existsIn(dir, name)
		require.NoError(t, err, name)
		require.False(t, there, name)
	}
}
