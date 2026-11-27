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
