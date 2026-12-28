// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// said has custodian index come to the destination and returns what the
// destination named in its handshake, as the custodian was given it once
// the destination's Evidence had verified.
func (f *custodyFixture) said(index uint32, g genomeKey) (kms.Named, error) {
	var got kms.Named
	_, err := f.coords[index].CoordinateRestore(context.Background(), kms.CoordinationRequest{
		DecisionID:          ids.DecisionID(fmt.Sprintf("dec-of-custodian-%d", index)),
		DestinationKind:     tee.ProviderSimulated,
		DestinationEndpoint: "https://standby.test",
		OpenFor:             func() stdtime.Duration { return 10 * stdtime.Minute },
		Share: func(named kms.Named) ([]kms.KeyMaterial, error) {
			got = named
			return []kms.KeyMaterial{g.material(index)}, nil
		},
	})
	return got, err
}

// The destination says, beside the key it is assembling and under the
// same quote, which words of the sentinel's its copy of the outbox holds
// (ADR 0042, decision 6). They reach each custodian as the destination
// named them; a destination that holds none says that under its quote
// too; and one that could not read what it holds answers no handshake,
// rather than say nothing of it.
func TestCustody_TheDestinationNamesTheSentinelsWordsUnderItsQuote(t *testing.T) {
	t.Parallel()
	g5 := dealGenomeKey(t, 5)
	n := &naming{kid: g5.kid}
	both := []kms.OutboxWord{
		{Name: "heartbeat.json", SHA256: strings.Repeat("ab", 32)},
		{Name: "compromise.json", SHA256: strings.Repeat("cd", 32)},
	}
	var held atomic.Pointer[[]kms.OutboxWord]
	var unreadable atomic.Bool
	held.Store(&both)
	f := makeCustodyFixture(t, func(c *Config) {
		c.Custody.Assembling = n.assembling
		c.Custody.Words = func() ([]kms.OutboxWord, error) {
			if unreadable.Load() {
				return nil, errors.New("the copy of the outbox could not be read")
			}
			return *held.Load(), nil
		}
	})

	got, err := f.said(1, g5)
	require.NoError(t, err)
	require.Equal(t, kms.Named{KeyID: g5.kid, Words: both}, got)

	// It could not read what it holds: no handshake is answered, and
	// nothing is released on one.
	unreadable.Store(true)
	_, err = f.said(2, g5)
	require.Error(t, err)
	require.Len(t, f.view(t).Keys[0].Held, 1, "the second custodian's share was not taken")
	unreadable.Store(false)

	// It holds no word of the sentinel's: it names none, and the key all
	// the same.
	none := []kms.OutboxWord{}
	held.Store(&none)
	got, err = f.said(2, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, got.KeyID)
	require.Empty(t, got.Words)
}

// A destination that names no key names no word either: it is not asked
// what it holds.
func TestCustody_ADestinationThatNamesNoKeyNamesNoWord(t *testing.T) {
	t.Parallel()
	g5 := dealGenomeKey(t, 5)
	var asked atomic.Int64
	f := makeCustodyFixture(t, func(c *Config) {
		c.Custody.Words = func() ([]kms.OutboxWord, error) {
			asked.Add(1)
			return []kms.OutboxWord{{Name: "heartbeat.json", SHA256: strings.Repeat("ab", 32)}}, nil
		}
	})
	_, err := f.said(1, g5)
	require.ErrorContains(t, err, "the destination named no key it is assembling")
	require.Zero(t, asked.Load())
}
