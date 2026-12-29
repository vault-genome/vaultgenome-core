// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

// Store is Stage and then Commit.
func Store(dir string, r io.Reader, max int64) (Stored, error) {
	staged, err := Stage(dir, r, max)
	if err != nil {
		return Stored{}, err
	}
	return staged.Commit()
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	blob, _, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "store-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	br, err := NewReader(bytes.NewReader(blob))
	require.NoError(t, err)
	kid := br.Header.KeyID
	leftovers := func() []string {
		names, _ := filepath.Glob(filepath.Join(dir, ".upload-*"))
		return names
	}

	got, err := Store(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, err)
	sum := sha256.Sum256(blob)
	require.Equal(t, hex.EncodeToString(sum[:]), got.SHA256)
	require.Equal(t, kid, got.KeyID)
	require.EqualValues(t, len(blob), got.Bytes)
	require.False(t, got.AlreadyHere)
	stored, err := os.ReadFile(got.Path)
	require.NoError(t, err)
	require.Equal(t, blob, stored)

	again, err := Store(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, err)
	require.True(t, again.AlreadyHere)

	_, err = Store(dir, bytes.NewReader(append(append([]byte(nil), blob...), 0)), 1<<20)
	var taken *KeyTakenError
	require.True(t, errors.As(err, &taken))
	require.ErrorIs(t, err, ErrStoreKeyTaken)
	require.Equal(t, kid, taken.KeyID)
	require.Equal(t, filepath.Base(got.Path), taken.Existing)

	_, err = Store(dir, bytes.NewReader(blob), int64(len(blob))-1)
	require.ErrorIs(t, err, ErrStoreTooLarge)
	_, err = Store(dir, bytes.NewReader(nil), 1<<20)
	require.ErrorIs(t, err, ErrStoreEmpty)
	for _, cut := range []error{io.ErrUnexpectedEOF, fmt.Errorf("the line: %w", io.EOF)} {
		_, err = Store(dir, io.MultiReader(bytes.NewReader(blob), iotest.ErrReader(cut)), 1<<20)
		require.ErrorIs(t, err, ErrStoreCut)
		require.ErrorIs(t, err, cut)
		require.EqualError(t, err, "bundle: it did not arrive whole: "+cut.Error())
	}
	_, err = Store(dir, bytes.NewReader([]byte("not a bundle at all")), 1<<20)
	require.ErrorIs(t, err, ErrStoreNotBundle)
	_, err = Store(dir, bytes.NewReader(blob), 0)
	require.ErrorContains(t, err, "must be positive")
	_, err = Store(filepath.Join(dir, "missing"), bytes.NewReader(blob), 1<<20)
	require.ErrorContains(t, err, "stage")

	require.Empty(t, leftovers(), "nothing is left half-written")
	names, _ := filepath.Glob(filepath.Join(dir, "*.genome"))
	require.Len(t, names, 1, "only the stored bundle")
}

// Whatever its directory is called, another bundle of a key is found there. One
// that cannot be read may be of any key: nothing is stored beside it until it
// can be. What is no file, or no bundle, is in nobody's way.
func TestStore_WhatItCannotReadMayBeOfTheSameKey(t *testing.T) {
	blob, dek, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "store-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	require.NotEmpty(t, dek)
	another := append(slices.Clone(blob), 0) // other bytes under the same header
	for _, name := range []string{"genomes", "genomes[1]", "[*?"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "a directory.genome"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "no bundle.genome"), []byte("something else"), 0o600))
			got, err := Store(dir, bytes.NewReader(blob), 1<<20)
			require.NoError(t, err)
			_, err = Store(dir, bytes.NewReader(another), 1<<20)
			require.ErrorIs(t, err, ErrStoreKeyTaken)

			// A link that leads nowhere now may lead to a bundle of the key.
			link := filepath.Join(dir, "elsewhere.genome")
			require.NoError(t, os.Remove(got.Path))
			require.NoError(t, os.Symlink(filepath.Join(dir, "not there"), link))
			_, err = Store(dir, bytes.NewReader(blob), 1<<20)
			require.ErrorIs(t, err, fs.ErrNotExist)
			require.NoError(t, os.Remove(link))
			got, err = Store(dir, bytes.NewReader(blob), 1<<20)
			require.NoError(t, err)

			if os.Geteuid() == 0 {
				return // root reads files whatever their mode
			}
			require.NoError(t, os.Chmod(got.Path, 0))
			_, err = Store(dir, bytes.NewReader(another), 1<<20)
			require.NoError(t, os.Chmod(got.Path, 0o600))
			require.ErrorIs(t, err, fs.ErrPermission)
			require.ErrorContains(t, err, "one that is stored cannot be read, and may be of the same key: open "+got.Path)
			_, err = Store(dir, bytes.NewReader(another), 1<<20)
			require.ErrorIs(t, err, ErrStoreKeyTaken)

			_, err = storedKeyID(dir) // it opens, and does not read
			var failed *fs.PathError
			require.ErrorAs(t, err, &failed)

			staged, err := Stage(dir, bytes.NewReader(another), 1<<20)
			require.NoError(t, err)
			require.NoError(t, os.Chmod(dir, 0o300))
			_, err = staged.Commit()
			require.NoError(t, os.Chmod(dir, 0o700))
			require.ErrorIs(t, err, fs.ErrPermission)
			kept, err := os.ReadDir(dir)
			require.NoError(t, err)
			for _, e := range kept {
				require.True(t, strings.HasSuffix(e.Name(), ".genome"), "%s is left half-written", e.Name())
			}
		})
	}
}

// What has gone since the directory was listed is in nobody's way. A link that
// leads nowhere has not gone.
func TestOfTheKey_WhatIsListedAndNotThere(t *testing.T) {
	dir := t.TempDir()
	blob, _, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "store-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	got, err := Store(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, err)
	before := filepath.Join(dir, " listed before it.genome")
	require.NoError(t, os.WriteFile(before, blob, 0o600))
	kept, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NoError(t, os.Remove(before))
	name, err := ofTheKey(dir, kept, got.KeyID)
	require.NoError(t, err)
	require.Equal(t, filepath.Base(got.Path), name)

	require.NoError(t, os.Symlink(filepath.Join(dir, "not there"), before))
	kept, err = os.ReadDir(dir)
	require.NoError(t, err)
	_, err = ofTheKey(dir, kept, got.KeyID)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// Two bundles of one key staged at once — read as they come, one after
// the other or together — are decided by their Commits, one at a time:
// the first stores, the second is refused for the key, and nothing of
// either is left staged (the reading orders nothing).
func TestStage_ReadsWithoutOrderAndCommitDecides(t *testing.T) {
	dir := t.TempDir()
	blob, _, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "stage-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	other := append(append([]byte(nil), blob...), 0)
	first, err := Stage(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, err)
	second, err := Stage(dir, bytes.NewReader(other), 1<<20)
	require.NoError(t, err)
	names, _ := filepath.Glob(filepath.Join(dir, ".upload-*"))
	require.Len(t, names, 2, "both staged")
	names, _ = filepath.Glob(filepath.Join(dir, "*.genome"))
	require.Empty(t, names, "nothing stored before a Commit")

	got, err := first.Commit()
	require.NoError(t, err)
	require.False(t, got.AlreadyHere)
	_, err = second.Commit()
	require.ErrorIs(t, err, ErrStoreKeyTaken)
	names, _ = filepath.Glob(filepath.Join(dir, ".upload-*"))
	require.Empty(t, names, "nothing is left staged")
	names, _ = filepath.Glob(filepath.Join(dir, "*.genome"))
	require.Equal(t, []string{got.Path}, names)

	// The same bytes staged again are already here, and leave nothing.
	again, err := Stage(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, err)
	stored, err := again.Commit()
	require.NoError(t, err)
	require.True(t, stored.AlreadyHere)
	names, _ = filepath.Glob(filepath.Join(dir, ".upload-*"))
	require.Empty(t, names)
}
