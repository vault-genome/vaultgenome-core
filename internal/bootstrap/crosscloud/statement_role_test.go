// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A fleet server says what it is (ADR 0044, decision 3): standing by when
// it runs no sentinel; the primary of the turn its sentinel went on in,
// with as many of the custodians' words its sentinel holds as give a key
// back, the first in their order; halted, with none. A primary that holds
// fewer words than that is answered with no statement.
func TestStatement_SaysWhatTheServerIs(t *testing.T) {
	t.Parallel()
	// No sentinel runs here: standing by.
	f := makeStatementFixture(t)
	f.knows.set(func(k *knows) { k.kept = ptrTo(3) })
	raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(1)))
	require.NoError(t, err)
	s, err := f.reads(raw, custodianAsks(1), number(1))
	require.NoError(t, err)
	require.Equal(t, sentinel.RoleStandingBy, s.Role)
	require.Empty(t, s.Words)

	var role sentinel.ServerRole
	var turn uint64
	var words [][]byte
	f = makeStatementFixture(t, func(c *Config) {
		c.Custody.Statement.Role = func() (sentinel.ServerRole, uint64, [][]byte) { return role, turn, words }
	})
	f.knows.set(func(k *knows) { k.kept = ptrTo(3) })
	said := func(asker uint32, n byte) (sentinel.Statement, []byte, error) {
		t.Helper()
		raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(asker), number(n)))
		if err != nil {
			return sentinel.Statement{}, nil, err
		}
		// Read under its sentinel's key: what it says, whatever an asker
		// then holds its words to.
		s, err := sentinel.ReadStatement(raw, f.sentinel.Public(), f.receiver.custody.Threshold)
		require.NoError(t, err)
		return s, raw, nil
	}

	// The primary of turn 5, its sentinel holding three custodians' words:
	// the first two go out, and the turn is its sentinel's.
	role, turn, words = sentinel.RolePrimary, 5, [][]byte{[]byte("word of one"), []byte("word of two"), []byte("word of three")}
	s, _, err = said(1, 2)
	require.NoError(t, err)
	require.Equal(t, sentinel.RolePrimary, s.Role)
	require.Equal(t, ptrTo(5), s.Turn)
	require.Equal(t, words[:2], s.Words)
	// An asker that holds the words to its custodians takes them only if
	// they are words; these are not.
	_, err = f.reads(mustSaid(t, f, 2, 3), custodianAsks(2), number(3))
	require.ErrorContains(t, err, "says it is the primary of turn 5")

	// Halted: no words, and the turn is the one its records keep.
	role, words = sentinel.RoleHalted, nil
	s, _, err = said(3, 4)
	require.NoError(t, err)
	require.Equal(t, sentinel.RoleHalted, s.Role)
	require.Equal(t, ptrTo(3), s.Turn)
	require.Empty(t, s.Words)

	// The primary with fewer words than give a key back says nothing.
	f.clock.Step(DefaultStatementEvery)
	role, words = sentinel.RolePrimary, [][]byte{[]byte("word of one")}
	_, _, err = said(1, 5)
	require.ErrorContains(t, err, "this server says it is the primary of turn 5, with the words of 1 custodians; it takes 2")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
}

// mustSaid is the raw statement fleet server 2 gives custodian i asking
// with number n.
func mustSaid(t *testing.T, f *statementFixture, i uint32, n byte) []byte {
	t.Helper()
	raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(i), number(n)))
	require.NoError(t, err)
	return raw
}
