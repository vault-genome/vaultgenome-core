// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// sharings is a keeper as its machine's opening is made of it: what it
// holds, or why it cannot say.
type sharings struct {
	held []failover.HeldGeneration
	err  error
}

func (s sharings) Sharings() ([]failover.HeldGeneration, error) { return s.held, s.err }

// The opening of a machine with more than one keeper names what they hold
// together, as one machine holds it (failover.MergeHeld; ADR 0042,
// decision 8). After a failover the keeper of the standby's chain, which
// the machine answers with, holds generation 3 by what a re-dealing made;
// the keeper of the primary's chain, closed, holds generation 2 by its
// sentinel's sharing and by what the machine joined in the re-dealing, and
// generation 3 as the first does. The opening names generation 2 before
// generation 3, and the sentinel's sharing of generation 2 first — not the
// first keeper's list and then the second's, which names generation 3
// before generation 2 and is no opening (statement). A keeper that cannot
// say what it holds is the opening's error.
func TestCustodianHost_AnOpeningNamesWhatTheKeepersHoldTogether(t *testing.T) {
	sharing := func(keyID, redealing string, serial uint64, stood int) failover.HeldSharing {
		t.Helper()
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)
		_, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		require.NoError(t, err)
		return failover.HeldSharing{Holding: statement.Holding{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}, Redealing: redealing, Serial: serial, Stood: stood}
	}
	g2, g3 := "genome-000000000002-g2-000000000002", "genome-000000000003-g3-000000000003"
	redealing := strings.Repeat("ab", 32)
	sealed2, joined2, made3 := sharing(g2, "", 0, 0), sharing(g2, redealing, 4, 12), sharing(g3, redealing, 4, 12)
	standby := sharings{held: []failover.HeldGeneration{{KeyID: g3, Generation: 3, Sharings: []failover.HeldSharing{made3}}}}
	closed := sharings{held: []failover.HeldGeneration{
		{KeyID: g2, Generation: 2, Sharings: []failover.HeldSharing{sealed2, joined2}},
		{KeyID: g3, Generation: 3, Sharings: []failover.HeldSharing{made3}},
	}}

	said, err := openingOf([]sharer{standby, closed})
	require.NoError(t, err)
	require.Equal(t, []statement.Holding{sealed2.Holding, joined2.Holding, made3.Holding}, said)

	cannot := errors.New("the store of re-dealings is not read")
	_, err = openingOf([]sharer{standby, sharings{err: cannot}})
	require.ErrorIs(t, err, cannot)
}
