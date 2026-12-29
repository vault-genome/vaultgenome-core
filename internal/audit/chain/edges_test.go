// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package chain_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

const auditKID = ids.KeyID("audit-key-1")

// startsAt is a segment that says where it starts, or that it cannot.
type startsAt struct {
	chaintest.Store
	first int
	tip   []byte
	err   error
}

func (s *startsAt) Start() (int, []byte, error) { return s.first, s.tip, s.err }

// saysBoth answers with an event and an error at once.
type saysBoth struct{ chaintest.Store }

func (saysBoth) At(int) (audit_event.AuditEvent, bool, error) {
	return audit_event.AuditEvent{EventID: "half-read"}, true, chaintest.ErrUnreadable
}

// Each part of what a segment says of its start is held by itself.
func TestOpenPersistentChain_HoldsEachPartOfAStart(t *testing.T) {
	t.Parallel()
	signer := newAuditStore(t, auditKID)
	whole := make([]byte, audit_event.HashSize)
	for name, store := range map[string]*startsAt{
		"an index below the first": {first: -1, tip: whole},
		"a hash too short":         {first: 3, tip: whole[1:]},
	} {
		_, err := chain.OpenPersistentChain(store, signer)
		require.ErrorContains(t, err, "not an index and a 32-byte hash", name)
	}
	unread := errors.New("the start cannot be read")
	_, err := chain.OpenPersistentChain(&startsAt{tip: whole, err: unread}, signer)
	require.ErrorIs(t, err, unread)
	_, err = chain.OpenPersistentChain(&chaintest.Store{}, nil)
	require.ErrorContains(t, err, "needs a store and a resolver")
}

// A link that does not hold is named by its number in the whole log, not by
// its place in the file.
func TestPersistentChain_NamesTheEventOfTheWholeLog(t *testing.T) {
	t.Parallel()
	signer := newAuditStore(t, auditKID)
	segment := &startsAt{first: 5, tip: make([]byte, audit_event.HashSize)}
	c, err := chain.OpenPersistentChain(segment, signer)
	require.NoError(t, err)
	for _, id := range []string{"evt-6", "evt-7"} {
		_, err := c.Append(skeleton(id, auditKID), signer)
		require.NoError(t, err)
	}
	segment.Kept[1].PrevHash = make([]byte, audit_event.HashSize)
	require.ErrorContains(t, c.Verify(signer), "event #6")
	_, err = chain.OpenPersistentChain(segment, signer)
	require.ErrorContains(t, err, "event #6")
}

// A rotation has both its parts, and the event that opens the next segment
// has a signer.
func TestPersistentChain_RotateIsWhole(t *testing.T) {
	t.Parallel()
	signer := newAuditStore(t, auditKID)
	c, err := chain.OpenPersistentChain(&chaintest.Store{}, signer)
	require.NoError(t, err)
	next := func(int, int, []byte) (chain.Persister, error) { return &chaintest.Store{}, nil }
	unsigned := func() (audit_event.AuditEvent, keys.Signer, error) {
		return skeleton("evt-closing", auditKID), nil, nil
	}
	_, err = c.Rotate(nil, unsigned)
	require.ErrorContains(t, err, "rotate needs both functions")
	_, err = c.Rotate(next, nil)
	require.ErrorContains(t, err, "rotate needs both functions")

	rotated, err := c.Rotate(next, unsigned)
	require.True(t, rotated)
	require.ErrorContains(t, err, "signer required")
	require.ErrorContains(t, err, "its closing was not recorded")

	// Nothing is asked of a chain that lacks the record of a closing, and the
	// reason it gives stays the first one.
	asked := false
	rotated, err = c.Rotate(func(int, int, []byte) (chain.Persister, error) { asked = true; return nil, nil }, unsigned)
	require.False(t, rotated)
	require.ErrorContains(t, err, "signer required")
	require.False(t, asked)
}

// An event before the live segment is out of range whatever the store says,
// and what comes with an error is no event.
func TestPersistentChain_EventAtAnswersOnce(t *testing.T) {
	t.Parallel()
	signer := newAuditStore(t, auditKID)
	segment := &startsAt{first: 5, tip: make([]byte, audit_event.HashSize)}
	c, err := chain.OpenPersistentChain(segment, signer)
	require.NoError(t, err)
	segment.Unreadable = true
	_, ok, err := c.EventAt(4)
	require.NoError(t, err)
	require.False(t, ok)
	_, _, err = c.EventAt(5)
	require.ErrorIs(t, err, chaintest.ErrUnreadable)

	c, err = chain.OpenPersistentChain(&saysBoth{}, signer)
	require.NoError(t, err)
	evt, ok, err := c.EventAt(0)
	require.ErrorIs(t, err, chaintest.ErrUnreadable)
	require.False(t, ok)
	require.Empty(t, evt)
	require.Equal(t, shared_errors.CodeOf(chaintest.ErrUnreadable), shared_errors.CodeOf(err), "the store's error, as it is")
}
