// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A share of the sharing a key was assembled from that comes after it was
// assembled is a late release (finding A6-9): the destination names it —
// the latest of its custodian — and tells of it, so that the key's receipt
// names it. A release again by a custodian whose share gave the key is not
// late.
func TestCustody_AReleaseThatComesLateIsNamed(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var told []ids.KeyID
	f := makeCustodyFixture(t, func(c *Config) {
		c.OnLate = func(kid ids.KeyID) { mu.Lock(); defer mu.Unlock(); told = append(told, kid) }
	})
	g := dealGenomeKey(t, 2)
	_, err := f.release(1, g)
	require.NoError(t, err)
	_, err = f.release(2, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Empty(t, f.receiver.Late(g.kid))
	require.Empty(t, f.view(t).Keys[0].Custody.Late)

	_, err = f.release(3, g)
	require.NoError(t, err)
	late := f.receiver.Late(g.kid)
	require.Len(t, late, 1)
	require.Equal(t, uint32(3), late[0].Index)
	require.Equal(t, string(custodianKID(3)), late[0].Custodian)
	require.Equal(t, "dec-of-custodian-3", late[0].DecisionID)
	require.NotEmpty(t, late[0].RequestID)
	require.NotEmpty(t, late[0].TokenID)
	require.Equal(t, late, f.view(t).Keys[0].Custody.Late, "the custody view names it too")

	_, err = f.release(1, g)
	require.NoError(t, err)
	require.Equal(t, late, f.receiver.Late(g.kid), "a release of a custodian whose share gave the key named late")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []ids.KeyID{g.kid}, told)
}

// A share that lay here when the key was assembled, from the shares of others,
// is named as one that came late is: its custodian released it, and finds the
// restore by it. All three shares lie here before the first of their tokens is
// done: each token but the last brings a share of a key that is assembled
// already too, and the destination tells of that one first.
func TestCustody_AShareThatLayHereAndWasNotNeededIsNamed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		tune []func(*Config)
		in   func(f *custodyFixture, index uint32, gs ...genomeKey) (kms.CoordinationResult, error)
	}{
		"of custodians": {nil, (*custodyFixture).release},
		"in a turn of a ring": {[]func(*Config){ofFleet}, func(f *custodyFixture, index uint32, gs ...genomeKey) (kms.CoordinationResult, error) {
			return f.releaseIn(index, inTurn(2), gs...)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			then := map[ids.KeyID]func(){}
			f := makeCustodyFixture(t, append(tc.tune, func(c *Config) {
				c.OnLate = func(kid ids.KeyID) {
					if next := then[kid]; next != nil {
						next()
					}
				}
			})...)
			one, two, three := dealGenomeKey(t, 1), dealGenomeKey(t, 2), dealGenomeKey(t, 3)
			for _, r := range []struct {
				index uint32
				of    genomeKey
			}{{1, one}, {2, one}, {2, two}, {3, two}} {
				_, err := tc.in(f, r.index, r.of)
				require.NoError(t, err)
			}
			then[one.kid] = func() { // custodian 3's share of the third key lies here
				_, err := tc.in(f, 1, two, three)
				require.NoError(t, err)
			}
			then[two.kid] = func() { // and custodian 1's
				require.Len(t, f.view(t).Keys[2].Held, 2)
				require.Nil(t, f.registered.key(three.kid))
				_, err := tc.in(f, 2, three)
				require.NoError(t, err)
			}
			third, err := tc.in(f, 3, one, three)
			require.NoError(t, err)

			require.Equal(t, three.key, f.registered.key(three.kid))
			all := f.deliveries.all()
			got := all[len(all)-1]
			require.Equal(t, []ids.KeyID{three.kid}, got.KeyIDs)
			require.Len(t, got.Custody.Releases, 2)
			require.Equal(t, []uint32{1, 2}, []uint32{got.Custody.Releases[0].Index, got.Custody.Releases[1].Index})
			late := []receipt.Release{{Index: 3, Custodian: string(custodianKID(3)), DecisionID: "dec-of-custodian-3", RequestID: string(third.HandshakeRequestID), TokenID: string(third.TokenID)}}
			require.Equal(t, late, f.receiver.Late(three.kid))
			require.Equal(t, late, got.Custody.Late, "and the delivery says it")
			require.Empty(t, f.receiver.Refused(three.kid))
			require.Empty(t, f.view(t).Keys[2].Held)
		})
	}
}

// The releases that came late stand in the order of their custodians' indices,
// the latest of each.
func TestAssembly_LateReleasesInOrder(t *testing.T) {
	a := &assembly{}
	require.Empty(t, a.lateReleases())
	for _, r := range []receipt.Release{{Index: 5, TokenID: "a"}, {Index: 1, TokenID: "b"}, {Index: 3, TokenID: "c"}, {Index: 1, TokenID: "d"}} {
		a.cameLate(r.Index, r)
	}
	require.Equal(t, []receipt.Release{{Index: 1, TokenID: "d"}, {Index: 3, TokenID: "c"}, {Index: 5, TokenID: "a"}}, a.lateReleases())
}

// A share refused after its key was assembled is named among the refused as
// it comes — the latest of its custodian —, and the key is told again, so
// that its receipt is signed again (finding A6-9): a custodian whose share
// of another sharing comes then confirms the restore by its own token
// there. As first built such a refusal went into the record of the
// assembly and not into the receipt: on servers a machine that came in by
// a re-dealing released its share of the new sharing nine times to a
// standby that had assembled the key from the old sharing, had no word,
// and closed its decision not completed.
func TestCustody_AShareRefusedAfterTheKeyWasAssembledIsNamed(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var told []ids.KeyID
	f := makeCustodyFixture(t, func(c *Config) {
		c.OnLate = func(kid ids.KeyID) { mu.Lock(); defer mu.Unlock(); told = append(told, kid) }
	})
	g := dealGenomeKey(t, 2)
	_, err := f.release(1, g)
	require.NoError(t, err)
	_, err = f.release(2, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Empty(t, f.receiver.Refused(g.kid))
	// Custodian 3's share of another sharing of the same key, as a
	// re-dealing makes one: refused, named, and the key told.
	anew := dealKeyAs(t, g.key, g.kid)
	_, err = f.release(3, anew)
	require.ErrorContains(t, err, "the key was assembled from sharing")
	refused := f.receiver.Refused(g.kid)
	require.Len(t, refused, 1)
	require.Equal(t, uint32(3), refused[0].Index)
	require.Equal(t, string(custodianKID(3)), refused[0].Custodian)
	require.Contains(t, refused[0].Reason, "the key was assembled from sharing")
	first := refused[0].TokenID
	require.NotEmpty(t, first)
	// It comes again: its latest token takes the place of the one before.
	_, err = f.release(3, anew)
	require.Error(t, err)
	again := f.receiver.Refused(g.kid)
	require.Len(t, again, 1, "the latest of each custodian")
	require.NotEqual(t, first, again[0].TokenID)
	require.Empty(t, f.receiver.Late(g.kid), "a share of another sharing is no late release")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []ids.KeyID{g.kid, g.kid}, told, "told at each refusal after the assembly")
}
