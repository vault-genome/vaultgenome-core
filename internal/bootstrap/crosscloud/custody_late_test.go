// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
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

	_, err = f.release(3, g)
	require.NoError(t, err)
	late := f.receiver.Late(g.kid)
	require.Len(t, late, 1)
	require.Equal(t, uint32(3), late[0].Index)
	require.Equal(t, string(custodianKID(3)), late[0].Custodian)
	require.Equal(t, "dec-of-custodian-3", late[0].DecisionID)
	require.NotEmpty(t, late[0].RequestID)
	require.NotEmpty(t, late[0].TokenID)

	_, err = f.release(1, g)
	require.NoError(t, err)
	require.Equal(t, late, f.receiver.Late(g.kid), "a release of a custodian whose share gave the key named late")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []ids.KeyID{g.kid}, told)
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
