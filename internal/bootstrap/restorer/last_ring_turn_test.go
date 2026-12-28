// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"io/fs"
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
// turn of the ring of a policy of that serial — or, with no turn, under
// custodians and no ring — and returns where its receipt is.
func restoredIn(t *testing.T, serial uint64, turn *uint64) string {
	t.Helper()
	custody := assembledFrom()
	if turn != nil {
		custody.Ring = &receipt.Ring{PolicySerial: serial, PolicySHA256: strings.Repeat("ab", 32), Turn: *turn}
	}
	return restoredUnder(t, crosscloud.Delivery{Custody: custody, Until: time.Now().Add(time.Hour).UTC()})
}

// restoredUnder has a fixture restore one genome whose key came by that delivery,
// and returns where its receipt is.
func restoredUnder(t *testing.T, came crosscloud.Delivery) string {
	t.Helper()
	f := newFixture(t)
	f.r = f.open()
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	came.KeyIDs, came.At = []ids.KeyID{ids.KeyID(kid)}, time.Now().UTC()
	f.r.Delivered(came)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	return f.restores
}

// ofSerial asks for the ring that has gone round under one policy, of that
// serial.
func ofSerial(serial uint64) OfRing {
	return func(named receipt.Ring) bool { return named.PolicySerial == serial }
}

// The latest turn of the ring the receipts in any of the directories name,
// whatever order they are named in, under whichever of the policies the ring
// has gone round under. A turn of another ring says nothing of this one's. A
// receipt of no ring names none, nor does one of a key that came whole, a
// directory of no receipt adds nothing, and a receipt that does not read is an
// error.
func TestLastRingTurn(t *testing.T) {
	ten, two, twenty := uint64(10), uint64(2), uint64(20)
	later, earlier, none := restoredIn(t, 7, &ten), restoredIn(t, 7, &two), restoredIn(t, 0, nil)
	before, whole := restoredIn(t, 6, &twenty), restoredUnder(t, crosscloud.Delivery{DecisionID: "dec-1", RequestID: "req-1", TokenID: "tok-1"})
	for _, dirs := range [][]string{{later, earlier}, {earlier, later}, {none, earlier, later}, {whole, earlier, later}, {before, earlier, later}} {
		turn, known, err := LastRingTurn(ofSerial(7), dirs...)
		require.NoError(t, err)
		require.True(t, known)
		require.Equal(t, uint64(10), turn, "dirs %v", dirs)
	}
	turn, known, err := LastRingTurn(ofSerial(7), earlier, none)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, uint64(2), turn)
	turn, known, err = LastRingTurn(ofSerial(6), before, earlier, later)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, uint64(20), turn, "the other ring")
	turn, known, err = LastRingTurn(func(named receipt.Ring) bool { return named.PolicySerial == 6 || named.PolicySerial == 7 }, before, earlier, later)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, uint64(20), turn, "one ring that went round under both policies")
	_, known, err = LastRingTurn(ofSerial(7), none, whole, before, t.TempDir())
	require.NoError(t, err)
	require.False(t, known, "no receipt of this ring")
	_, known, err = LastRingTurn(ofSerial(7))
	require.NoError(t, err)
	require.False(t, known, "no directory")

	bad := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bad, "genome-x"+receiptSuffix), []byte("{"), 0o600))
	turn, known, err = LastRingTurn(ofSerial(7), bad, later)
	require.ErrorContains(t, err, "receipt")
	require.True(t, known)
	require.Equal(t, uint64(10), turn, "what reads is taken all the same")
}

// The directory of a turn may have any name; one that cannot be read is an
// error, and not one that holds no restore, as one is that is not there.
func TestLastRingTurn_ReadsADirectoryOfAnyName(t *testing.T) {
	three, two := uint64(3), uint64(2)
	other := restoredIn(t, 7, &two)
	_, known, err := LastRingTurn(ofSerial(7), filepath.Join(t.TempDir(), "not there"))
	require.NoError(t, err)
	require.False(t, known)
	for _, name := range []string{"turn", "turn[1]", "[*?"} {
		dir := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.Rename(restoredIn(t, 7, &three), dir))
		turn, known, err := LastRingTurn(ofSerial(7), dir)
		require.NoError(t, err)
		require.True(t, known, name)
		require.Equal(t, three, turn, name)
		if os.Geteuid() == 0 {
			continue // root reads directories whatever their mode
		}
		require.NoError(t, os.Chmod(dir, 0))
		turn, known, err = LastRingTurn(ofSerial(7), dir, other)
		require.NoError(t, os.Chmod(dir, 0o700))
		require.ErrorIs(t, err, fs.ErrPermission, name)
		require.True(t, known, name)
		require.Equal(t, two, turn, "%s: what reads is taken all the same", name)
	}
}
