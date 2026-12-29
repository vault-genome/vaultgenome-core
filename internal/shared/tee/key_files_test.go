// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
)

// keyDir is a directory of key files and the seal of a simulated host.
type keyDir struct {
	t    *testing.T
	dir  string
	seal KeyFileSeal
}

func newKeyDir(t *testing.T) keyDir {
	t.Helper()
	host, err := NewSimulated([]byte("key-files"), bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	return keyDir{t, t.TempDir(), SealOfHost(host, SealerKindSimulated, ProviderSimulated, host.Measurement())}
}

func (d keyDir) put(name, key string) string {
	d.t.Helper()
	path := filepath.Join(d.dir, name)
	require.NoError(d.t, os.WriteFile(path, []byte(key), 0o600))
	return path
}

// holds says whether some file of the directory still holds key as it is.
func (d keyDir) holds(key string) bool {
	d.t.Helper()
	found := false
	require.NoError(d.t, filepath.WalkDir(d.dir, func(path string, e os.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		found = found || bytes.Contains(raw, []byte(key))
		return err
	}))
	return found
}

// A path that is a link leads to the key: the file it leads to is sealed, the
// link stays one, and nowhere is the bare key left.
func TestSealKeyFiles_SealsWhereTheKeyLies(t *testing.T) {
	d := newKeyDir(t)
	d.put("privkey1.pem", "the key of the server")
	link := filepath.Join(d.dir, "privkey.pem")
	require.NoError(t, os.Symlink("privkey1.pem", link))
	files := []KeyFile{{Name: "tls.server_key", Path: link}, {Name: "token", Path: d.put("token", "the token")}}

	sealed, already, err := SealKeyFiles(files, "", d.seal, durable.Replace)
	require.NoError(t, err)
	require.Equal(t, files, sealed)
	require.Empty(t, already)
	require.False(t, d.holds("the key of the server"), "no bare key is left")
	require.False(t, d.holds("the token"))
	to, err := os.Readlink(link)
	require.NoError(t, err)
	require.Equal(t, "privkey1.pem", to)
	raw, err := os.ReadFile(link)
	require.NoError(t, err)
	require.NoError(t, d.seal.Holds(raw, "tls.server_key"))

	sealed, already, err = SealKeyFiles(files, "", d.seal, durable.Replace)
	require.NoError(t, err)
	require.Empty(t, sealed)
	require.NotNil(t, sealed, "an empty list, and not none")
	require.Equal(t, files, already)
}

// The files are read under root where it is given, and named as the
// configuration has them.
func TestSealKeyFiles_UnderARoot(t *testing.T) {
	d := newKeyDir(t)
	d.put("token", "the token")
	files := []KeyFile{{Name: "token", Path: "/token"}}
	sealed, _, err := SealKeyFiles(files, d.dir, d.seal, durable.Replace)
	require.NoError(t, err)
	require.Equal(t, files, sealed)
	require.False(t, d.holds("the token"))
}

// Whatever is wrong with one file is found before the first is sealed.
func TestSealKeyFiles_SealsNothingWhereOneIsWrong(t *testing.T) {
	for name, tc := range map[string]struct {
		second func(d keyDir, first string) KeyFile
		want   string
	}{
		"one file for two settings": {func(_ keyDir, first string) KeyFile { return KeyFile{Name: "second", Path: first} },
			"first and second name one file"},
		"one file for two settings, by a link": {func(d keyDir, first string) KeyFile {
			link := filepath.Join(d.dir, "link")
			require.NoError(d.t, os.Symlink(first, link))
			return KeyFile{Name: "second", Path: link}
		}, "first and second name one file"},
		"missing": {func(d keyDir, _ string) KeyFile { return KeyFile{Name: "second", Path: filepath.Join(d.dir, "absent")} }, "read second"},
		"empty":   {func(d keyDir, _ string) KeyFile { return KeyFile{Name: "second", Path: d.put("empty", "")} }, "second (\""},
		"of another length": {func(d keyDir, _ string) KeyFile {
			return KeyFile{Name: "second", Path: d.put("short", "short"), Len: 32}
		}, "must be exactly 32 bytes (got 5)"},
		"sealed for another setting": {func(d keyDir, _ string) KeyFile {
			raw, err := d.seal.Seal([]byte("the third key"), "third")
			require.NoError(d.t, err)
			return KeyFile{Name: "second", Path: d.put("sealed", string(raw))}
		}, "is sealed already, and does not serve here"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newKeyDir(t)
			first := d.put("first", "the first key")
			_, _, err := SealKeyFiles([]KeyFile{{Name: "first", Path: first}, tc.second(d, first)}, "", d.seal, durable.Replace)
			require.ErrorContains(t, err, tc.want)
			raw, err := os.ReadFile(first)
			require.NoError(t, err)
			require.Equal(t, "the first key", string(raw), "the first is as it was")
		})
	}
}

// A bare key goes only once its sealed form is held good.
func TestSealKeyFiles_KeepsTheBareKeyUntilTheSealedOneIsGood(t *testing.T) {
	d := newKeyDir(t)
	files := []KeyFile{{Name: "first", Path: d.put("first", "the first key")}}
	why := errors.New("does not open")
	for _, s := range []KeyFileSeal{
		{Seal: d.seal.Seal, Holds: func([]byte, string) error { return why }},
		{Seal: func([]byte, string) ([]byte, error) { return nil, why }, Holds: d.seal.Holds},
	} {
		_, _, err := SealKeyFiles(files, "", s, durable.Replace)
		require.ErrorIs(t, err, why)
		require.True(t, d.holds("the first key"))
	}
}
