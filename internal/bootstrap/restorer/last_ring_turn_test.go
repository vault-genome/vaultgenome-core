// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// restoredIn has a fixture restore one genome whose key was assembled in a
// turn of a ring — or, with none, under custodians and no ring — and
// returns where its receipt is.
func restoredIn(t *testing.T, turn *uint64) string {
	t.Helper()
	f := newFixture(t)
	f.r = f.open()
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	custody := assembledFrom()
	if turn != nil {
		custody.Ring = &receipt.Ring{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Turn: *turn}
	}
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: custody})
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	return f.restores
}

// The latest turn the receipts in any of the directories name, whatever
// order they are named in; a receipt of no ring names none, a directory of
// no receipt adds nothing, and a receipt that does not read is an error.
func TestLastRingTurn(t *testing.T) {
	ten, two := uint64(10), uint64(2)
	later, earlier, none := restoredIn(t, &ten), restoredIn(t, &two), restoredIn(t, nil)
	for _, dirs := range [][]string{{later, earlier}, {earlier, later}, {none, earlier, later}} {
		turn, known, err := LastRingTurn(dirs...)
		require.NoError(t, err)
		require.True(t, known)
		require.Equal(t, uint64(10), turn, "dirs %v", dirs)
	}
	turn, known, err := LastRingTurn(earlier, none)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, uint64(2), turn)
	_, known, err = LastRingTurn(none, t.TempDir())
	require.NoError(t, err)
	require.False(t, known, "no receipt of a ring")
	_, known, err = LastRingTurn()
	require.NoError(t, err)
	require.False(t, known, "no directory")

	bad := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bad, "genome-x"+receiptSuffix), []byte("{"), 0o600))
	_, _, err = LastRingTurn(later, bad)
	require.ErrorContains(t, err, "receipt")
}
