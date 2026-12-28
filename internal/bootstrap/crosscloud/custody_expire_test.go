// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
)

// A share whose custodian's decision is closed is not among those a key
// is assembled from (finding A8-4): what is expired goes before the shares
// are chosen, not after. Custodian one's share is held, and its decision
// closes; custodian two's comes, and the key is assembled once a third
// share is there. As first built the closed share was chosen, then erased
// as it was combined: the sharing was put on record as failed for the
// life of the assembly, and the honest shares of it were refused — what a
// custodian could bring about by its decision_open_ms.
func TestCustody_AShareWhoseDecisionClosedIsNotChosen(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 2)
	_, err := f.releaseWith(1, stdtime.Minute, g)
	require.NoError(t, err)
	f.clock.Step(stdtime.Minute)

	// Custodian two's share of the sharing is held beside it — as at the
	// moment a token's shares are kept, before the key is assembled.
	f.receiver.mu.Lock()
	a := f.receiver.assemblies[g.kid]
	require.NotNil(t, a)
	a.held[2] = map[string]*heldShare{g.cm.ID(): {
		sharing: g.cm.ID(), cm: g.cm, raw: g.shares[1].Bytes(),
		release: receipt.Release{Index: 2, Custodian: string(custodianKID(2)), DecisionID: "dec-of-custodian-2", RequestID: "req-of-custodian-2", TokenID: string(custodianKID(2)) + "-token"},
		until:   f.clock.Now().Add(10 * stdtime.Minute),
	}}
	f.receiver.mu.Unlock()
	require.False(t, f.receiver.assemble(g.kid), "one share of a decision that is open")
	f.receiver.mu.Lock()
	failed := len(f.receiver.assemblies[g.kid].failed)
	f.receiver.mu.Unlock()
	require.Zero(t, failed, "the sharing is put on record as failed")

	_, err = f.release(3, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
}
