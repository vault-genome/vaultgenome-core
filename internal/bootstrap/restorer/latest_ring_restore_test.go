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
	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
)

// gatedIn has a fixture restore a model through the gate given, its key
// assembled in a turn of the ring of a policy of that serial, and returns
// where its receipt is and the record of the restore.
func gatedIn(t *testing.T, serial, turn uint64, gate *GateConfig) (string, Record) {
	t.Helper()
	f := newFixture(t)
	f.r = f.open()
	f.r = f.goingOn(gate, nil)
	blob, dek, kid := f.seal(modelGenome(t))
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	custody := assembledFrom()
	custody.Ring = &receipt.Ring{PolicySerial: serial, PolicySHA256: strings.Repeat("ab", 32), Turn: turn}
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: custody, Until: time.Now().Add(time.Hour).UTC()})
	f.r.work(context.Background())
	return f.restores, f.record(kid)
}

// The restore the ring's hand goes on from is the one of the latest turn
// of the ring whose gate ran and passed, whatever order the directories are
// named in: not one whose gate failed, not one no gate looked at, not one of
// another ring. It is said as its receipt
// says it — the turn, the key, the tree, the generation, the digests of the
// bundle and of the payload. Of two in one turn, the later restored. With
// none, none; a receipt that does not read is an error.
func TestLatestRingRestore(t *testing.T) {
	failing := &GateConfig{Command: door(t, []float32{9, -2}, []float32{0.25, 3}), Tolerance: equivalence.Tolerance{Atol: 1e-3}, Required: true}
	three, rec := gatedIn(t, 7, 3, exactDoor(t))
	require.Equal(t, StateRestored, rec.State, rec.Error)
	one, _ := gatedIn(t, 7, 1, exactDoor(t))
	five, failed := gatedIn(t, 7, 5, failing)
	require.Equal(t, StateGateFailed, failed.State)
	other, _ := gatedIn(t, 6, 9, exactDoor(t))
	eight := uint64(8)
	ungated := restoredIn(t, 7, &eight)

	_, rc, err := receipt.Load(filepath.Join(three, rec.KeyID+receiptSuffix))
	require.NoError(t, err)
	want := RingRestore{Turn: 3, KeyID: rec.KeyID, Dir: three, Tree: filepath.Join(three, rec.KeyID), Generation: rc.Generation,
		BundleSHA256: rc.BundleSHA256, PayloadSHA256: rc.PayloadSHA256, RestoredAt: rc.RestoredAt}
	require.Equal(t, rec.BundleSHA256, want.BundleSHA256)
	require.Equal(t, rec.Result.PayloadSHA256, want.PayloadSHA256)
	for _, dirs := range [][]string{{three, one, five, other, ungated}, {ungated, other, five, one, three}, {one, three}} {
		got, ok, err := LatestRingRestore(ofSerial(7), dirs...)
		require.NoError(t, err)
		require.True(t, ok, "dirs %v", dirs)
		require.Equal(t, want, got, "dirs %v", dirs)
	}
	_, ok, err := LatestRingRestore(ofSerial(7), five, other, ungated, t.TempDir())
	require.NoError(t, err)
	require.False(t, ok, "no restore of this ring whose gate passed")
	_, ok, err = LatestRingRestore(ofSerial(7))
	require.NoError(t, err)
	require.False(t, ok, "no directory")

	// Two in one turn: the later, whichever is read first.
	again, rec2 := gatedIn(t, 7, 3, exactDoor(t))
	for _, dirs := range [][]string{{again, three}, {three, again}} {
		got, ok, err := LatestRingRestore(ofSerial(7), dirs...)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, rec2.KeyID, got.KeyID, "the later of two restores in one turn")
	}

	bad := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bad, "genome-x"+receiptSuffix), []byte("{"), 0o600))
	_, _, err = LatestRingRestore(ofSerial(7), three, bad)
	require.ErrorContains(t, err, "receipt")
}
