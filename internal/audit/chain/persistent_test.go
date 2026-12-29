// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package chain_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// countsLoads counts how many times the whole log was read.
type countsLoads struct {
	chaintest.Store
	loads int
}

func (s *countsLoads) Load() ([]audit_event.AuditEvent, error) {
	s.loads++
	return s.Store.Load()
}

// A chain on a real bbolt file survives the process: reopened, it has the
// same events and tip, and new events link on to the old ones.
func TestPersistentChain_SurvivesReopen(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("audit-key-1")
	keysStore := newAuditStore(t, kid)
	path := filepath.Join(t.TempDir(), "audit.db")

	s, err := store.Open(path)
	require.NoError(t, err)
	c, err := chain.OpenPersistentChain(s, keysStore)
	require.NoError(t, err)
	for _, id := range []string{"evt-1", "evt-2", "evt-3"} {
		_, err := c.Append(skeleton(id, kid), keysStore)
		require.NoError(t, err)
	}
	tip := c.Tip()
	require.NoError(t, s.Close())

	s, err = store.Open(path)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	c, err = chain.OpenPersistentChain(s, keysStore)
	require.NoError(t, err)
	require.Equal(t, 3, c.Len())
	require.Equal(t, tip, c.Tip())

	fourth, err := c.Append(skeleton("evt-4", kid), keysStore)
	require.NoError(t, err)
	require.Equal(t, tip, fourth.PrevHash, "the new event links to the last persisted one")
	require.NoError(t, c.Verify(keysStore))
	stored, err := s.Load()
	require.NoError(t, err)
	require.Len(t, stored, 4)
}

// Opening refuses any log that does not verify end to end.
func TestPersistentChain_RefusesTamperedLog(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("audit-key-1")
	keysStore := newAuditStore(t, kid)
	build := func() *chaintest.Store {
		p := &chaintest.Store{}
		c, err := chain.OpenPersistentChain(p, keysStore)
		require.NoError(t, err)
		for _, id := range []string{"evt-1", "evt-2", "evt-3"} {
			_, err := c.Append(skeleton(id, kid), keysStore)
			require.NoError(t, err)
		}
		return p
	}

	for name, tamper := range map[string]func(p *chaintest.Store){
		"payload edited": func(p *chaintest.Store) { p.Kept[1].Payload = []byte(`{"note":"nothing happened"}`) },
		"event removed":  func(p *chaintest.Store) { p.Kept = append(p.Kept[:1], p.Kept[2:]...) },
		"reordered":      func(p *chaintest.Store) { p.Kept[0], p.Kept[1] = p.Kept[1], p.Kept[0] },
		"re-signed by another key": func(p *chaintest.Store) {
			other := ids.KeyID("intruder")
			otherStore := newAuditStore(t, other)
			evt := p.Kept[2]
			evt.SigningKeyID = other
			require.NoError(t, evt.SignWith(otherStore))
			p.Kept[2] = evt
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := build()
			tamper(p)
			_, err := chain.OpenPersistentChain(p, keysStore)
			require.Error(t, err)
			require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "got %v", err)
		})
	}
}

// The chain cannot see its own tail being cut off; the tip recorded
// elsewhere can.
func TestPersistentChain_TruncationShowsInTheTip(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("audit-key-1")
	keysStore := newAuditStore(t, kid)
	p := &chaintest.Store{}
	c, err := chain.OpenPersistentChain(p, keysStore)
	require.NoError(t, err)
	for _, id := range []string{"evt-1", "evt-2"} {
		_, err := c.Append(skeleton(id, kid), keysStore)
		require.NoError(t, err)
	}
	recorded := c.Tip()

	p.Kept = p.Kept[:1]
	reopened, err := chain.OpenPersistentChain(p, keysStore)
	require.NoError(t, err, "a clean prefix still verifies")
	require.NotEqual(t, recorded, reopened.Tip(), "but its tip is not the recorded one")
}

// If the event cannot be persisted, the decision it records is not taken:
// the chain does not advance.
func TestPersistentChain_PersistFailureLeavesChainUnchanged(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("audit-key-1")
	keysStore := newAuditStore(t, kid)
	p := &chaintest.Store{}
	c, err := chain.OpenPersistentChain(p, keysStore)
	require.NoError(t, err)
	_, err = c.Append(skeleton("evt-1", kid), keysStore)
	require.NoError(t, err)
	tip := c.Tip()

	p.Full = true
	_, err = c.Append(skeleton("evt-2", kid), keysStore)
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	require.Equal(t, 1, c.Len())
	require.Equal(t, tip, c.Tip())

	_, err = chain.OpenPersistentChain(nil, keysStore)
	require.Error(t, err)
	_, err = c.Append(skeleton("evt-3", kid), nil)
	require.Error(t, err)
}

// The chain keeps its tip and its length, not its events: opening walks
// the store without loading it, EventAt and Verify read the store, and
// only Events — the export — loads it whole. A store that cannot be read
// is out of range to EventAt, empty to Events, an error to Verify and to
// Open — the store's error, not an integrity refusal.
func TestPersistentChain_KeepsNoEventsInMemory(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("audit-key-1")
	keysStore := newAuditStore(t, kid)
	p := &countsLoads{}
	c, err := chain.OpenPersistentChain(p, keysStore)
	require.NoError(t, err)
	for _, id := range []string{"evt-1", "evt-2", "evt-3"} {
		_, err := c.Append(skeleton(id, kid), keysStore)
		require.NoError(t, err)
	}
	require.Equal(t, 3, c.Len())
	require.Equal(t, p.Kept[2].Hash, c.Tip())

	second, ok := audittest.EventAt(t, c, 1)
	require.True(t, ok)
	require.Equal(t, p.Kept[1].EventID, second.EventID)
	second.Payload[0] = '!'
	require.Equal(t, byte('{'), p.Kept[1].Payload[0], "EventAt hands out a copy")
	_, ok = audittest.EventAt(t, c, 3)
	require.False(t, ok)
	_, ok = audittest.EventAt(t, c, -1)
	require.False(t, ok)
	require.NoError(t, c.Verify(keysStore))
	require.Equal(t, 0, p.loads, "opening, appending, EventAt and Verify never load the whole log")

	require.Len(t, audittest.Events(t, c), 3)
	require.Equal(t, 1, p.loads, "Events, the export, reads it whole")

	reopened, err := chain.OpenPersistentChain(p, keysStore)
	require.NoError(t, err)
	require.Equal(t, 3, reopened.Len())
	require.Equal(t, c.Tip(), reopened.Tip())
	require.Equal(t, 1, p.loads, "reopening walks, it does not load")

	p.Kept[1].Payload = []byte(`{"note":"nothing happened"}`)
	err = c.Verify(keysStore)
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "got %v", err)

	// A store that cannot be read is no empty log, nor one short of an
	// index: its error is the answer.
	p.Unreadable = true
	_, ok, err = c.EventAt(0)
	require.False(t, ok)
	require.ErrorIs(t, err, chaintest.ErrUnreadable)
	events, err := c.Events()
	require.Nil(t, events)
	require.ErrorIs(t, err, chaintest.ErrUnreadable)
	require.ErrorIs(t, c.Verify(keysStore), chaintest.ErrUnreadable)
	_, err = chain.OpenPersistentChain(p, keysStore)
	require.ErrorIs(t, err, chaintest.ErrUnreadable)
	require.False(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "a store that cannot be read is not a tampered log")
}
