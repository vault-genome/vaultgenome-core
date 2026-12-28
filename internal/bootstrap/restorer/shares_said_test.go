// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// A shares file here that is not the one its generation's record names is
// not that generation's: the generation before it is the newest held
// whole, and why is said — once for as long as the file stays what it is.
// Whoever can write where a destination keeps its copy of the outbox can
// put such a file there: an envelope in the place of another, a byte
// more. A file that is not there yet is on its way, and nothing is said
// of it.
func TestWhole_ASharesFileThatIsNotTheRecordsIsSaidOnce(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	p.seal(1)
	chain := p.seal(2)
	path := filepath.Join(f.bundles, sentinel.SharesName(1))
	dealt, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, sentinel.SharesDigest(dealt), chain[1].Custody.SharesSHA256)

	const says = "the shares file here is not what its generation's record names"
	newest := func() uint64 {
		t.Helper()
		whole, ok, err := f.r.Whole(p.key.Public())
		require.NoError(t, err)
		require.True(t, ok)
		return whole.Generation
	}
	said := func() int { return strings.Count(f.logs.String(), says) }
	require.Equal(t, uint64(1), newest())
	require.Zero(t, said())

	// The shares as they were dealt, and a byte more: another file.
	more := append(bytes.Clone(dealt), '\n')
	require.NoError(t, os.WriteFile(path, more, 0o644))
	for range 3 {
		require.Equal(t, uint64(0), newest())
	}
	require.Equal(t, 1, said(), f.logs.String())
	require.Contains(t, f.logs.String(), "generation=1")
	require.Contains(t, f.logs.String(), sentinel.SharesDigest(more)[:12])
	require.Contains(t, f.logs.String(), sentinel.SharesDigest(dealt)[:12])

	// The envelope of one share in the place of another's: another file
	// again, and said again, once.
	doc, err := escrow.ParseShares(dealt)
	require.NoError(t, err)
	doc.Shares[0].Ciphertext = doc.Shares[1].Ciphertext
	swapped, err := doc.Marshal()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, swapped, 0o644))
	for range 3 {
		require.Equal(t, uint64(0), newest())
	}
	require.Equal(t, 2, said(), f.logs.String())
	require.Contains(t, f.logs.String(), sentinel.SharesDigest(swapped)[:12])

	// Not there: nothing more is said. As it was dealt: the generation is
	// held whole again. And a file put in its place after that is said
	// anew, though it is one that was said before.
	require.NoError(t, os.Remove(path))
	require.Equal(t, uint64(0), newest())
	require.Equal(t, 2, said())
	require.NoError(t, os.WriteFile(path, dealt, 0o644))
	require.Equal(t, uint64(1), newest())
	require.Equal(t, 2, said())
	require.NoError(t, os.WriteFile(path, swapped, 0o644))
	for range 2 {
		require.Equal(t, uint64(0), newest())
	}
	require.Equal(t, 3, said(), f.logs.String())

	// With the shares of the generation before it another file too, no
	// generation is held whole, and that is said of each. What was said
	// of a generation is forgotten once the chain here no longer holds
	// it: the copy has lost its oldest record.
	kept := func() []uint64 {
		f.r.scanMu.Lock()
		defer f.r.scanMu.Unlock()
		return slices.Sorted(maps.Keys(f.r.sharesSaid))
	}
	require.Equal(t, []uint64{1}, kept())
	before := filepath.Join(f.bundles, sentinel.SharesName(0))
	first, err := os.ReadFile(before)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(before, append(first, '\n'), 0o644))
	for range 2 {
		_, ok, err := f.r.Whole(p.key.Public())
		require.NoError(t, err)
		require.False(t, ok, "a generation is held whole with a shares file that is not its record's")
	}
	require.Equal(t, 4, said(), f.logs.String())
	require.Contains(t, f.logs.String(), "generation=0")
	require.Equal(t, []uint64{0, 1}, kept())
	require.NoError(t, os.Remove(filepath.Join(f.bundles, sentinel.RecordName(0))))
	_, ok, err := f.r.Whole(p.key.Public())
	require.NoError(t, err)
	require.False(t, ok)
	// Nor does it say of itself that it holds one, with a time of sealing.
	held, ok, err := f.r.HeldWhole(p.key.Public())
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, sentinel.HeldWhole{}, held)
	require.Equal(t, []uint64{1}, kept())
	require.Equal(t, 4, said(), f.logs.String())
}
