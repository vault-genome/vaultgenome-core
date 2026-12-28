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
	"sync"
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
	require.Equal(t, []ids.KeyID{ids.KeyID(kid), ids.KeyID(kid)}, asked, "asked when the receipt is signed, and once it is, for what came meanwhile")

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

// A release of the key's sharing that came late is named in the receipt
// (finding A6-9): those that came before it was signed in its signing,
// which is then its only one; one that comes after has it signed again —
// naming the late releases as they stand, and nothing else of it
// changed —, kept on disk in the place of the one before, so that a
// daemon started again serves it.
func TestRestorer_SignsAgainForAReleaseThatCameLate(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	late := []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"}}
	lateNow := func(ids.KeyID) []receipt.Release {
		mu.Lock()
		defer mu.Unlock()
		return append([]receipt.Release(nil), late...)
	}
	logged := &said{}
	var err error
	f.r, err = New(Config{
		BundleDir: f.bundles, RestoreDir: f.restores,
		Keys: f.keys, Erase: f.keys.EraseSealing, TEE: f.tee, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(logged, nil)),
		LateReleases: lateNow,
	})
	require.NoError(t, err)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	f.r.LateCame(ids.KeyID(kid)) // before anything is signed: nothing to do
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: assembledFrom()})
	f.r.work(context.Background())
	verifier := tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement())
	first, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc1, _, err := receipt.Verify(first, verifier)
	require.NoError(t, err)
	require.Equal(t, late, rc1.Custody.Late, "the late release that came before the signing")
	require.Zero(t, logged.count("the receipt was signed again"), "a late release that came before the signing is in its signing: the receipt is signed once")

	mu.Lock()
	late = append(late, receipt.Release{Index: 4, Custodian: "custodian-4", DecisionID: "dec-4", RequestID: "req-4", TokenID: "tok-4"})
	mu.Unlock()
	f.r.LateCame(ids.KeyID(kid))
	require.Equal(t, 1, logged.count("the receipt was signed again"), "a late release that came after the signing")
	again, rec, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc2, _, err := receipt.Verify(again, verifier)
	require.NoError(t, err)
	require.Equal(t, lateNow(""), rc2.Custody.Late)
	require.Equal(t, lateNow(""), rec.Custody.Late, "the record says what the receipt says")
	rc1.Custody.Late = rc2.Custody.Late
	require.Equal(t, rc1, rc2, "nothing else of the receipt changed")

	s2, _, ok := f.open().Receipt(kid)
	require.True(t, ok)
	require.Equal(t, again, s2, "a daemon started again serves the receipt signed again")
}

// A share refused after the receipt was signed has it signed again, naming
// the refused shares as they stand, and nothing else of it changed
// (finding A6-9, as for a late release): a custodian whose share of another
// sharing came then confirms the restore by its own token there. As first
// built the restorer signed again only where it was told of late releases,
// so that one told of the shares refused alone left the receipt as it was.
func TestRestorer_SignsAgainForAShareRefusedAfterTheSigning(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	var refused []receipt.RefusedShare
	refusedNow := func(ids.KeyID) []receipt.RefusedShare {
		mu.Lock()
		defer mu.Unlock()
		return append([]receipt.RefusedShare(nil), refused...)
	}
	logged := &said{}
	var err error
	f.r, err = New(Config{
		BundleDir: f.bundles, RestoreDir: f.restores,
		Keys: f.keys, Erase: f.keys.EraseSealing, TEE: f.tee, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(logged, nil)),
		RefusedShares: refusedNow,
	})
	require.NoError(t, err)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: assembledFrom()})
	f.r.work(context.Background())
	verifier := tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement())
	first, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc1, _, err := receipt.Verify(first, verifier)
	require.NoError(t, err)
	require.Empty(t, rc1.Custody.Refused)

	mu.Lock()
	refused = []receipt.RefusedShare{{Index: 1, Custodian: "custodian-4", TokenID: "tok-4", Reason: "is of sharing 1a2b3c4d5e6f; the key was assembled from sharing 6f5e4d3c2b1a"}}
	mu.Unlock()
	f.r.LateCame(ids.KeyID(kid))
	require.Equal(t, 1, logged.count("the receipt was signed again"), "a share refused after the signing")
	again, rec, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc2, _, err := receipt.Verify(again, verifier)
	require.NoError(t, err)
	require.Equal(t, refusedNow(""), rc2.Custody.Refused, "the share refused after the signing is named")
	require.Equal(t, refusedNow(""), rec.Custody.Refused, "the record says what the receipt says")
	rc1.Custody.Refused = rc2.Custody.Refused
	require.Equal(t, rc1, rc2, "nothing else of the receipt changed")

	s2, _, ok := f.open().Receipt(kid)
	require.True(t, ok)
	require.Equal(t, again, s2, "a daemon started again serves the receipt signed again")
}

// quotes is a TEE beside whose first quote something else happens.
type quotes struct {
	tee.Producer
	once      sync.Once
	meanwhile func()
}

func (q *quotes) Quote(nonce tee.Nonce) (tee.Evidence, error) {
	q.once.Do(q.meanwhile)
	return q.Producer.Quote(nonce)
}

// What comes while the receipt is being signed is not in that receipt: it is
// signed again at once, whether a release came late or a share was refused.
// Nothing tells of it afterwards.
func TestRestorer_SignsAgainForWhatCameWhileItSigned(t *testing.T) {
	late := []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"}}
	refused := []receipt.RefusedShare{{Index: 1, Custodian: "custodian-4", TokenID: "tok-4", Reason: "is of sharing 1a2b3c4d5e6f; the key was assembled from sharing 6f5e4d3c2b1a"}}
	for name, tc := range map[string]struct {
		late    []receipt.Release
		refused []receipt.RefusedShare
	}{"a late release": {late: late}, "a share refused": {refused: refused}, "both": {late, refused}, "nothing": {}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			came := false
			logged := &said{}
			var err error
			f.r, err = New(Config{
				BundleDir: f.bundles, RestoreDir: f.restores,
				Keys: f.keys, Erase: f.keys.EraseSealing, Kind: tee.ProviderSimulated,
				Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(logged, nil)),
				LateReleases: func(ids.KeyID) []receipt.Release {
					if !came {
						return nil
					}
					return tc.late
				},
				RefusedShares: func(ids.KeyID) []receipt.RefusedShare {
					if !came {
						return nil
					}
					return tc.refused
				},
				TEE: &quotes{Producer: f.tee, meanwhile: func() { came = true }},
			})
			require.NoError(t, err)
			blob, dek, kid := f.seal(adapter)
			require.NoError(t, os.MkdirAll(f.bundles, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-3.genome"), blob, 0o644))
			require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
			f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: assembledFrom()})
			f.r.work(context.Background())
			require.True(t, came)
			signed, _, ok := f.r.Receipt(kid)
			require.True(t, ok)
			rc, _, err := receipt.Verify(signed, tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement()))
			require.NoError(t, err)
			require.Equal(t, tc.late, rc.Custody.Late)
			require.Equal(t, tc.refused, rc.Custody.Refused)
			again := 0
			if tc.late != nil || tc.refused != nil {
				again = 1
			}
			require.Equal(t, again, logged.count("the receipt was signed again"))

			// The receipt of a key that was released whole names no custody, and
			// nothing is asked about one.
			blob, dek, kid = f.seal(map[string]string{"other.txt": "another genome"})
			require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "gen-4.genome"), blob, 0o644))
			f.release(kid, dek, "whole")
			f.r.work(context.Background())
			require.Equal(t, StateRestored, f.record(kid).State)
			require.Equal(t, again, logged.count("the receipt was signed again"))
			require.Zero(t, logged.count("level=ERROR"))
		})
	}
}

// said is what a restorer logs, read while it runs.
type said struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *said) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// count is how many times msg was logged.
func (s *said) count(msg string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.buf.String(), msg)
}
