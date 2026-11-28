// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A handshake's key is erased when its life ends, whether anything comes
// for it or not (finding A8-10): a token taken on its way, and the key
// left in memory, would open the genome's key. Erased at the next
// handshake only, it stayed for as long as no other came. The table is
// read here as it stands: Outstanding purges as it counts.
func TestHandleHandshakeRequest_AHandshakesKeyIsErasedWhenItsLifeEnds(t *testing.T) {
	t.Parallel()
	f := makeReceiverFixture(t, func(c *Config) { c.Clock, c.PendingTTL = shared_time.NewSystemClock(), 100*stdtime.Millisecond })
	_, err := f.receiver.HandleHandshakeRequest(signedHandshakeAt(t, f, "xcc-req-life", stdtime.Now().UTC()))
	require.NoError(t, err)
	f.receiver.mu.Lock()
	pk := f.receiver.pending["xcc-req-life"]
	f.receiver.mu.Unlock()
	require.NotNil(t, pk)
	priv := pk.priv
	require.NotEqual(t, make([]byte, len(priv)), priv)
	require.Eventually(t, func() bool {
		f.receiver.mu.Lock()
		defer f.receiver.mu.Unlock()
		return len(f.receiver.pending) == 0
	}, 5*stdtime.Second, 20*stdtime.Millisecond, "the key of a handshake past its life, with nothing else come")
	require.Equal(t, make([]byte, len(priv)), priv, "erased, and not only dropped")
}
