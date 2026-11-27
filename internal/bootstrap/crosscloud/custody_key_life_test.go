// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// A key assembled from custodians' shares is kept while one of the
// decisions they were released under is open, and erased when the last of
// them closes, with what was assembled of it (finding A8-10): the standby
// restores it, and tries again a restore that failed, while one of them
// can still take the receipt; a later release, under decisions open then,
// assembles the key anew. Custodian one releases under a decision open for
// two minutes, custodian two under one open for ten: the key is assembled
// and registered. At two minutes it is held still; at ten it is erased —
// the keystore holds it no more, and the destination holds no assembly of
// it and no delivery —; under new decisions the two release again, and the
// key is assembled and registered anew.
func TestCustody_AnAssembledKeyGoesWithTheLastOfItsDecisions(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 2)
	_, err := f.releaseWith(1, 2*stdtime.Minute, g)
	require.NoError(t, err)
	_, err = f.releaseWith(2, 10*stdtime.Minute, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	expire := func() {
		f.receiver.mu.Lock()
		defer f.receiver.mu.Unlock()
		f.receiver.expireLocked(f.clock.Now().UTC())
	}
	held := func() (assembled, delivered bool) {
		f.receiver.mu.Lock()
		defer f.receiver.mu.Unlock()
		_, assembled = f.receiver.assemblies[g.kid]
		_, delivered = f.receiver.delivered[g.kid]
		return assembled, delivered
	}

	f.clock.Step(2 * stdtime.Minute)
	expire()
	require.Equal(t, g.key, f.registered.key(g.kid), "erased while one of the decisions it came under is open")
	require.Empty(t, f.registered.erasures())

	f.clock.Step(8 * stdtime.Minute)
	expire()
	require.Nil(t, f.registered.key(g.kid), "held once the last of its decisions closed")
	require.Equal(t, []ids.KeyID{g.kid}, f.registered.erasures())
	assembled, delivered := held()
	require.False(t, assembled, "the assembly kept")
	require.False(t, delivered, "the key held delivered")

	_, err = f.release(1, g)
	require.NoError(t, err)
	_, err = f.release(2, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid), "assembled anew under decisions open now")
}

// The key goes when the last of its decisions closes whether anything
// comes for it or not: with no handshake, release or count after it, the
// keystore holds it no more.
func TestCustody_AnAssembledKeyGoesWithNothingComingForIt(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 2)
	_, err := f.releaseWith(1, 40*stdtime.Millisecond, g)
	require.NoError(t, err)
	_, err = f.releaseWith(2, 60*stdtime.Millisecond, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	f.clock.Step(60 * stdtime.Millisecond)
	require.Eventually(t, func() bool { return f.registered.key(g.kid) == nil }, 5*stdtime.Second, 10*stdtime.Millisecond,
		"the key is held after the last of its decisions closed, with nothing coming for it")
}
