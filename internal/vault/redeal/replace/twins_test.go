// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
)

// twin gives the set one generation more with the number of the rig's last:
// another genome key of that number, as the generation of another chain is
// — after a failover the standby's chain begins at the number after the one
// restored, which the primary's chain may have reached. Its key's ID comes
// after the last one's, so that the rig's generations stay in the order the
// statements of a re-dealing name them: by number, and two of one number by
// the key's ID.
func (x *rig) twin() {
	x.t.Helper()
	last := x.kids[len(x.kids)-1]
	n, ok := bundle.GenerationOf(last)
	require.True(x.t, ok)
	for {
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(x.t, err)
		payload := sha256.Sum256(dek)
		keyID := bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), n, dek)
		if keyID <= last {
			continue
		}
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		require.NoError(x.t, err)
		x.kids, x.deks, x.old = append(x.kids, keyID), append(x.deks, dek), append(x.old, cm)
		x.sealed[keyID] = cm
		x.given[keyID] = map[string]keyshare.Share{"custodian-1": shares[0], "custodian-2": shares[1], "custodian-3": shares[2]}
		x.shares = append(x.shares, map[uint32]keyshare.Share{1: shares[0], 2: shares[1], 3: shares[2]})
		return
	}
}

// After a failover a set holds generations of two chains, and the standby's
// begins at a number the primary's may have reached: two genome keys of one
// generation number (ADR 0042, decision 11). A re-dealing deals both anew,
// each in its place — by the number, and two of one number by the key's ID
// —, and both come in force: any two of the new shares give each key, and
// the share of the machine that was lost fits neither.
func TestDeal_TwoGenerationsOfOneNumberAreBothDealtAnew(t *testing.T) {
	x := newRig(t)
	x.twin()
	require.Len(t, x.kids, 3)
	four, five, too := x.kids[0], x.kids[1], x.kids[2]
	for keyID, want := range map[string]uint64{four: 4, five: 5, too: 5} {
		n, ok := bundle.GenerationOf(keyID)
		require.True(t, ok)
		require.Equal(t, want, n)
	}
	require.NotEqual(t, five, too)

	p := x.parties()
	accepted := x.replaced(p)
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 2, "the openings, and the three generations in one certificate")
		require.Len(t, p[place].held(), 3)
		stood := p[place].stood()
		require.Len(t, stood, 2)
		var inForce []string
		for _, g := range stood[1].Generations {
			inForce = append(inForce, g.KeyID)
		}
		require.Equal(t, x.kids, inForce, "in force for the machine in place %d, in the statements' order", place)
	}
	generations := accepted1(t, accepted[1][1])
	require.Len(t, generations.Generations, 3)
	for g := range x.kids {
		require.Equal(t, x.kids[g], generations.Generations[g].KeyID)
		require.Equal(t, x.old[g][0], generations.Generations[g].Commitments[0], "the new sharing is of the same key")
		x.gives(p, g, generations.Generations[g].Commitments)
	}
}
