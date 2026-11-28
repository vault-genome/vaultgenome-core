// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"crypto/rand"
	"fmt"
	"slices"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A custodian may hold a share of more than one sharing of a key — during
// a re-dealing, the old one and the new (ADR 0042, decision 8) — and so
// may release one of each: no more than a re-dealing's opening may name.
func TestCustody_TheSharingsOfOneCustodianAreAsManyAsAnOpeningNames(t *testing.T) {
	require.Equal(t, statement.MaxHeld, MaxSharingsPerCustodian)
	require.Equal(t, MaxSharingsPerCustodian, kms.MaxSharesOfAKey, "a custodian releases no more than a destination takes")
}

// anotherSharing is a sharing of the same key under the same ID: what a
// re-dealing makes of a generation.
func anotherSharing(t *testing.T, g genomeKey) genomeKey {
	t.Helper()
	shares, cm, err := keyshare.Split(g.key, 2, 3, rand.Reader)
	require.NoError(t, err)
	return genomeKey{kid: g.kid, key: g.key, shares: shares, cm: cm}
}

// twoSharings deals a key and makes another sharing of it, and names the
// two old and new so that the old one's ID sorts first, or last. The
// destination holds each share to the commitments its token names and knows
// nothing of which sharing the sentinel dealt: which of the two is the
// sentinel's and which a re-dealing's is the same to it, and which of their
// IDs sorts first is the draw's — they are digests.
func twoSharings(t *testing.T, oldFirst bool) (old, anew genomeKey) {
	t.Helper()
	old = dealGenomeKey(t, 3)
	anew = anotherSharing(t, old)
	if (old.cm.ID() < anew.cm.ID()) != oldFirst {
		old, anew = anew, old
	}
	return old, anew
}

// The shares one custodian released of two sharings of a key wait side by
// side; a key is assembled from as many shares of one sharing, each from
// another custodian, as the threshold. Whichever sharing reaches it first
// gives the key — the old or the new, and the one whose ID sorts first among
// the custodian's sharings or the one whose ID sorts last: every sharing it
// holds counts, and not one by its place —, and the custodian's share of the
// other is on the record as not taken into it.
func TestCustody_ACustodianHasAShareOfEachSharingItHolds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		second, first bool
	}{
		{"the new sharing gives the key, and its ID sorts first", true, true},
		{"the new sharing gives the key, and its ID sorts last", true, false},
		{"the old sharing gives the key, and its ID sorts first", false, true},
		{"the old sharing gives the key, and its ID sorts last", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := makeCustodyFixture(t)
			// The old sharing sorts first when the one that gives the key is the
			// new and sorts last, or the old and sorts first.
			old, anew := twoSharings(t, c.second != c.first)
			one := &faulty{f: f, index: 1}
			tok, err := one.send(t, craft{g: old}, craft{g: anew})
			require.NoError(t, err, "one token of two sharings of one key")
			require.Nil(t, f.registered.key(old.kid), "one custodian gives no key, whatever it holds")
			held := f.view(t).Keys[0].Held
			require.Len(t, held, 2, "a share of each sharing")
			sharings := []string{held[0].Sharing, held[1].Sharing}
			require.ElementsMatch(t, []string{old.cm.ID(), anew.cm.ID()}, sharings)
			require.True(t, slices.IsSorted(sharings), "in the order of the sharings")
			require.Equal(t, uint32(1), held[0].Index)
			require.Equal(t, uint32(1), held[1].Index)

			by, other := old, anew
			if c.second {
				by, other = anew, old
			}
			require.Equal(t, c.first, by.cm.ID() < other.cm.ID(), "the sharing that gives the key sorts where the case has it")
			_, err = (&faulty{f: f, index: 2}).send(t, craft{g: by})
			require.NoError(t, err)
			require.Equal(t, old.key, f.registered.key(old.kid), "the key both sharings share")
			got := f.deliveries.all()
			require.Len(t, got, 1)
			require.Equal(t, by.cm.ID(), got[0].Custody.Sharing)
			require.Len(t, got[0].Custody.Releases, 2)
			require.Equal(t, []receipt.RefusedShare{{Index: 1, Custodian: "custodian-1", TokenID: string(tok.TokenID),
				Reason: fmt.Sprintf("is of sharing %s; the key was assembled from sharing %s", other.cm.ID()[:12], by.cm.ID()[:12])}}, got[0].Custody.Refused)
			require.Empty(t, f.view(t).Keys[0].Held, "nothing of a share stays once the key is assembled")
		})
	}
}

// A custodian's later release of a sharing takes the place of its earlier
// one of that sharing; a release of another sharing goes beside it.
func TestCustody_ALaterReleaseOfASharingTakesThePlaceOfTheEarlier(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	old := dealGenomeKey(t, 3)
	anew := anotherSharing(t, old)
	one := &faulty{f: f, index: 1}
	_, err := one.send(t, craft{g: old})
	require.NoError(t, err)
	again, err := one.send(t, craft{g: old})
	require.NoError(t, err)
	held := f.view(t).Keys[0].Held
	require.Len(t, held, 1, "one share of a sharing")
	require.Equal(t, string(again.TokenID), held[0].TokenID, "the later release in place of the earlier")
	beside, err := one.send(t, craft{g: anew})
	require.NoError(t, err)
	held = f.view(t).Keys[0].Held
	require.Len(t, held, 2, "a share of another sharing goes beside it")
	tokens := []string{held[0].TokenID, held[1].TokenID}
	require.ElementsMatch(t, []string{string(again.TokenID), string(beside.TokenID)}, tokens)
}

// Shares whose decision is closed are gone, of whichever sharings: a
// custodian whose shares of a key have all run out has no share of it here,
// and that key no longer counts toward the keys it may bring.
func TestCustody_SharesThatRanOutLeaveTheCustodianNoKeyHere(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.MaxKeys = 1 })
	a, b := dealGenomeKey(t, 1), dealGenomeKey(t, 2)
	_, err := (&faulty{f: f, index: 1}).send(t, craft{g: a, open: stdtime.Minute}, craft{g: anotherSharing(t, a), open: stdtime.Minute})
	require.NoError(t, err)
	_, err = f.release(1, b)
	require.ErrorContains(t, err, "custodian 1 has shares of 1 keys here already")
	f.clock.Step(stdtime.Minute)
	require.Empty(t, f.view(t).Keys[0].Held, "both of its shares ran out")
	_, err = f.release(1, b)
	require.NoError(t, err, "its key ran out: it may bring another")
}

// A custodian has one word on a generation: its refusal takes the place of
// every share of it that it released, of whichever sharing.
func TestStepBack_ARefusalTakesThePlaceOfEveryShareOfTheCustodian(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)
	_, err := (&faulty{f: f, index: 1}).send(t, craft{g: g5}, craft{g: anotherSharing(t, g5)})
	require.NoError(t, err)
	require.Len(t, f.view(t).Keys[0].Held, 2)
	_, _, err = f.answers(1, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	v := f.view(t)
	require.Empty(t, v.Keys[0].Held, "none of its shares is kept beside its refusal")
	require.Len(t, v.Refused[0].Refusals, 1)
}

// A custodian may bring shares of no more sharings of a key than a
// re-dealing's opening names, and no sharing twice in one token: what
// would go past that is refused, and what it holds stays.
func TestCustody_BoundsTheSharingsOfOneCustodian(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	crafts := []craft{{g: g}}
	for range MaxSharingsPerCustodian {
		crafts = append(crafts, craft{g: anotherSharing(t, g)})
	}
	one := &faulty{f: f, index: 1}

	// One token of more sharings than a custodian may have.
	_, err := one.send(t, crafts[0], crafts[1:]...)
	requireIntegrity(t, err)
	require.ErrorContains(t, err, fmt.Sprintf("brings shares of %d sharings of this key; no more than %d", MaxSharingsPerCustodian+1, MaxSharingsPerCustodian))
	// One token of one sharing twice is no token.
	_, err = one.send(t, crafts[0], crafts[0])
	require.Equal(t, shared_errors.CodeCrossFieldInconsistent, shared_errors.CodeOf(err), "%v", err)
	require.ErrorContains(t, err, "is a second share of one sharing of key")

	// As many as it may, then one more in a token of its own.
	_, err = one.send(t, crafts[0], crafts[1:MaxSharingsPerCustodian]...)
	require.NoError(t, err)
	require.Len(t, f.view(t).Keys[0].Held, MaxSharingsPerCustodian)
	_, err = one.send(t, crafts[MaxSharingsPerCustodian])
	requireIntegrity(t, err)
	require.ErrorContains(t, err, fmt.Sprintf("has shares of %d sharings of this key here; no more than %d", MaxSharingsPerCustodian, MaxSharingsPerCustodian))
	require.Len(t, f.view(t).Keys[0].Held, MaxSharingsPerCustodian, "what it holds stays")
	// A sharing it holds a share of already is taken again.
	_, err = one.send(t, crafts[1])
	require.NoError(t, err)

	// The bound is each custodian's own: another custodian's share of one of
	// them gives the key.
	_, err = (&faulty{f: f, index: 2}).send(t, crafts[2])
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Equal(t, crafts[2].g.cm.ID(), f.deliveries.all()[0].Custody.Sharing)
}
