// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// A key assembled while the destination reads its chain for the name
// keeps the name (finding A8-3): the name stays with a key assembled, and
// nothing of it is dropped for a newer generation the chain shows held
// whole meanwhile. Custodian one gives its share of generation 5, and
// custodian two's token waits; generation 6 comes to be held whole; while
// custodian three's handshake reads the chain, custodian two's token
// comes and the key of generation 5 is assembled. The handshake names
// generation 5 still, and nothing of generation 6 is taken: one key, one
// restore.
func TestCustody_AKeyAssembledWhileTheChainIsReadKeepsTheName(t *testing.T) {
	t.Parallel()
	g5, g6 := dealGenomeKey(t, 5), dealGenomeKey(t, 6)
	n := &naming{kid: g5.kid}
	var (
		mu   sync.Mutex
		hook func()
	)
	f := makeCustodyFixture(t, func(c *Config) {
		c.Custody.Assembling = func(setAside func(ids.KeyID) bool) (ids.KeyID, error) {
			mu.Lock()
			h := hook
			hook = nil
			mu.Unlock()
			if h != nil {
				h()
			}
			return n.assembling(setAside)
		}
	})
	_, err := f.release(1, g5)
	require.NoError(t, err)
	two := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := two.handshake(t)
	require.NoError(t, err)
	require.Equal(t, g5.kid, resp.Assembling)
	waiting := two.token(t, requestID, decisionID, resp, craft{g: g5})

	n.set(g6.kid)
	var given error
	mu.Lock()
	hook = func() { _, given = f.receiver.HandleKeyReleaseToken(waiting) }
	mu.Unlock()
	three := &faulty{f: f, index: 3}
	_, _, named, err := three.handshake(t)
	require.NoError(t, err)
	require.NoError(t, given, "custodian two's token, while the chain was read")
	require.Equal(t, g5.kid, named.Assembling, "the key assembled keeps the name")
	require.Equal(t, g5.key, f.registered.key(g5.kid))

	// Shares of generation 6 are of no key named: none is assembled, and
	// one key is delivered.
	_, _ = f.release(1, g6)
	_, _ = f.release(3, g6)
	require.Nil(t, f.registered.key(g6.kid), "a second generation assembled")
	require.Len(t, f.deliveries.all(), 1)
}
