// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A genome whose key was assembled from shares released in a turn of a
// fleet's ring is signed for as the move of that turn (ADR 0044, decision
// 2): the receipt is a v3 one and names the turn beside the releases. The
// record says what the receipt says; a receipt signed again for a release
// that came late names the turn still; and a daemon started again serves
// it and keeps the turn on its record.
func TestRestorer_SignsForAKeyAssembledInATurn(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	var late []receipt.Release
	var err error
	f.r, err = New(Config{
		BundleDir: f.bundles, RestoreDir: f.restores,
		Keys: f.keys, Erase: f.keys.EraseSealing, TEE: f.tee, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		LateReleases: func(ids.KeyID) []receipt.Release {
			mu.Lock()
			defer mu.Unlock()
			return append([]receipt.Release(nil), late...)
		},
	})
	require.NoError(t, err)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	ring := receipt.Ring{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Turn: 2}
	custody := assembledFrom()
	custody.Ring = &ring
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: custody, Until: time.Now().Add(time.Hour).UTC()})
	f.r.work(context.Background())

	rec := f.record(kid)
	require.Equal(t, StateRestored, rec.State, rec.Error)
	verifier := tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement())
	signed, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc, _, err := receipt.Verify(signed, verifier)
	require.NoError(t, err)
	require.Equal(t, receipt.SchemaV3, rc.Schema)
	require.Equal(t, &ring, rc.Custody.Ring)
	require.Equal(t, &ring, rec.Custody.Ring, "the record says what the receipt says")

	// A release of the turn comes late: the receipt is signed again, a v3
	// one of the same turn.
	mu.Lock()
	late = []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"}}
	mu.Unlock()
	f.r.LateCame(ids.KeyID(kid))
	again, rec, ok := f.r.Receipt(kid)
	require.True(t, ok)
	require.NotEqual(t, signed, again)
	rc2, _, err := receipt.Verify(again, verifier)
	require.NoError(t, err)
	require.Equal(t, receipt.SchemaV3, rc2.Schema)
	require.Equal(t, &ring, rc2.Custody.Ring)
	require.Equal(t, late, rc2.Custody.Late)
	require.Equal(t, &ring, rec.Custody.Ring)

	// Started again.
	s2, rec2, ok := f.open().Receipt(kid)
	require.True(t, ok)
	require.Equal(t, again, s2)
	require.Equal(t, &ring, rec2.Custody.Ring)
}
