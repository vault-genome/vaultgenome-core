// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// assembledFrom is the custody of a key two custodians' shares gave.
func assembledFrom() *receipt.Custody {
	return &receipt.Custody{
		Scheme: "shamir-pedersen-p384-v1", Threshold: 2, Sharing: strings.Repeat("5a", 32),
		Releases: []receipt.Release{
			{Index: 1, Custodian: "custodian-1", DecisionID: "dec-1", RequestID: "req-1", TokenID: "tok-1"},
			{Index: 3, Custodian: "custodian-3", DecisionID: "dec-3", RequestID: "req-3", TokenID: "tok-3"},
		},
	}
}

// A genome whose key was assembled here from custodians' shares is
// restored as any other, and signed for by naming the releases that gave
// the key: there is no one release to name. The receipt also names the
// shares refused for the key up to the moment it is signed.
func TestRestorer_SignsForAKeyAssembledFromShares(t *testing.T) {
	f := newFixture(t)
	late := receipt.RefusedShare{Index: 2, Custodian: "custodian-2", TokenID: "tok-2", Reason: "is not a share of the sharing its token names"}
	asked := []ids.KeyID{}
	var err error
	f.r, err = New(Config{
		BundleDir: f.bundles, RestoreDir: f.restores,
		Keys: f.keys, Erase: f.keys.EraseSealing, TEE: f.tee, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		RefusedShares: func(kid ids.KeyID) []receipt.RefusedShare {
			asked = append(asked, kid)
			return []receipt.RefusedShare{late}
		},
	})
	require.NoError(t, err)

	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: assembledFrom()})

	queued := f.record(kid)
	require.Equal(t, StateWaiting, queued.State)
	require.Empty(t, queued.DecisionID)
	require.Equal(t, assembledFrom(), queued.Custody)
	f.r.work(context.Background())

	rec := f.record(kid)
	require.Equal(t, StateRestored, rec.State, rec.Error)
	require.Equal(t, adapter, readTree(t, filepath.Join(f.restores, kid)))
	require.Equal(t, []ids.KeyID{ids.KeyID(kid)}, asked, "asked once, when the receipt is signed")

	signed, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc, m, err := receipt.Verify(signed, tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement()))
	require.NoError(t, err)
	require.Equal(t, f.tee.Measurement(), m)
	require.Equal(t, receipt.SchemaV2, rc.Schema)
	require.Equal(t, kid, rc.KeyID)
	require.Empty(t, rc.DecisionID)
	require.Empty(t, rc.RequestID)
	require.Empty(t, rc.TokenID)
	want := assembledFrom()
	want.Refused = []receipt.RefusedShare{late}
	require.Equal(t, want, rc.Custody)
	require.Equal(t, want, rec.Custody, "the record says what the receipt says")
	require.Equal(t, rec.Result.TreeSHA256, rc.TreeSHA256)

	// The record as it is served names the releases and no one release.
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"decision_id":""`)
	require.Contains(t, string(raw), `"custody":{"scheme":"shamir-pedersen-p384-v1","threshold":2,`)

	// A restarted daemon still serves the receipt, and its record names the releases.
	again := f.open()
	s2, rec2, ok := again.Receipt(kid)
	require.True(t, ok)
	require.Equal(t, signed, s2)
	require.Equal(t, StateRestored, rec2.State)
	require.Equal(t, want, rec2.Custody)
}

// Without a source of later refusals the receipt names what the delivery
// named; and the record of one authority's release is served as it was.
func TestRestorer_CustodyOfTheDeliveryAndTheRecordOfOneRelease(t *testing.T) {
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	custody := assembledFrom()
	custody.Refused = []receipt.RefusedShare{{Index: 2, Custodian: "custodian-2", TokenID: "tok-2", Reason: "does not check"}}
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: custody})
	f.r.work(context.Background())
	signed, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc, _, err := receipt.Verify(signed, tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement()))
	require.NoError(t, err)
	require.Equal(t, custody, rc.Custody)

	one := newFixture(t)
	blob, dek, kid = one.seal(adapter)
	require.NoError(t, os.MkdirAll(one.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(one.bundles, "gen-1.genome"), blob, 0o644))
	one.release(kid, dek, "drill-1")
	one.r.work(context.Background())
	raw, err := json.Marshal(one.record(kid))
	require.NoError(t, err)
	require.Contains(t, string(raw), `"key_id":"`+kid+`","decision_id":"drill-1","request_id":"req-drill-1","token_id":"tok-drill-1","state":"restored"`)
	require.NotContains(t, string(raw), `"custody"`)
	s1, _, _ := one.r.Receipt(kid)
	v1, _, err := receipt.Verify(s1, tee.NewSimulatedVerifier(one.tee.PublicKey(), one.tee.Measurement()))
	require.NoError(t, err)
	require.Equal(t, receipt.Schema, v1.Schema)
	require.Nil(t, v1.Custody)
}
