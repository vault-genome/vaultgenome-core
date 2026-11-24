// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// madeOver is a statement signed under ECDSA P-384 with its signature made
// over by a hand that holds no key: s for n − s, which verifies as the
// first does. Nothing else of the statement is touched.
func madeOver(t *testing.T, raw []byte) []byte {
	t.Helper()
	var signed struct {
		Signature []byte `json:"signature"`
	}
	require.NoError(t, json.Unmarshal(raw, &signed))
	require.Len(t, signed.Signature, 96, "a signature under ECDSA P-384 is r and s, 48 bytes each")
	s := new(big.Int).SetBytes(signed.Signature[48:])
	over := bytes.Clone(signed.Signature)
	s.Sub(elliptic.P384().Params().N, s).FillBytes(over[48:])
	was, is := base64.StdEncoding.EncodeToString(signed.Signature), base64.StdEncoding.EncodeToString(over)
	require.Equal(t, 1, bytes.Count(raw, []byte(was)))
	return bytes.Replace(raw, []byte(was), []byte(is), 1)
}

// A dealing a member took comes again otherwise than it came, by a hand
// that holds no key of the dealer's. Written in another form — a line feed
// after it, a space in it — it is no statement, and nothing is made of it.
// In its one form under another signature of the same words — which ECDSA
// lets anyone make of the first — it is the dealing the member took. The
// dealer dealt once, and nothing is held against it: no fault on the log,
// nothing kept apart, and whoever reads the two finds the same.
func TestMember_ADealingTakenComesAgainOtherwise(t *testing.T) {
	x := newRig(t)
	key, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	x.machines[2].key = key
	m := x.member()
	offer, to := x.offerOf(m, 2)
	two := x.deals(2, offer, to, nil)
	for _, raw := range [][]byte{x.opens(two), two} {
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.True(t, out.Taken())
	}
	check := statement.DealingCheck{Check: x.check(2), Redealing: x.r, Threshold: 2, Members: m.seated}
	as := func(when string) {
		t.Helper()
		require.Empty(t, x.log, when)
		require.Empty(t, x.kept(m, kept.Refused), when)
		took := x.kept(m, kept.Dealing)
		require.Len(t, took, 2, when)
		require.True(t, has(took, 2, statement.Digest(two)), when)
	}
	as("as it was dealt")

	for name, other := range map[string][]byte{
		"a line feed after it":  append(bytes.Clone(two), '\n'),
		"a space before it":     append([]byte{' '}, two...),
		"a space after a comma": bytes.Replace(two, []byte(`,"`), []byte(`, "`), 1),
	} {
		_, err := statement.ParseDealing(other, check)
		require.ErrorIs(t, err, statement.ErrForm, name)
		_, err = m.Dealt(other)
		require.ErrorIs(t, err, statement.ErrForm, name)
		require.ErrorIs(t, check.Twice(two, other), statement.ErrForm, name)
		require.NotErrorIs(t, check.Twice(two, other), statement.ErrDealerFault, name)
		as(name)
	}

	over := madeOver(t, two)
	require.NotEqual(t, two, over)
	_, err = statement.ParseDealing(over, check)
	require.NoError(t, err, "the signature made over verifies as the dealer's")
	require.Equal(t, statement.Digest(two), statement.Digest(over))
	require.NoError(t, check.Twice(two, over))
	require.NoError(t, check.Twice(over, two))
	// It comes, and after a restart: the dealing that was taken.
	for _, again := range []Member{m, x.member()} {
		out, err := again.Dealt(over)
		require.NoError(t, err)
		require.True(t, out.Taken(), "one dealing under two signatures is held against its dealer: %v", out.Fault)
		require.Equal(t, statement.Digest(two), out.Digest)
		as("under a signature made over")
	}
	// What is kept is what came first.
	for _, s := range x.kept(m, kept.Dealing) {
		require.NotEqual(t, over, s.Raw)
	}
}

// A dealing comes first under a signature made over, and then as its dealer
// signed it: one dealing, whichever came first.
func TestMember_ADealingComesFirstUnderASignatureMadeOver(t *testing.T) {
	x := newRig(t)
	key, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	x.machines[2].key = key
	m := x.member()
	offer, to := x.offerOf(m, 2)
	two := x.deals(2, offer, to, nil)
	opening := x.opens(two)
	for _, raw := range [][]byte{madeOver(t, opening), opening, madeOver(t, two), two} {
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.True(t, out.Taken(), "one dealing under two signatures is held against its dealer: %v", out.Fault)
	}
	require.Empty(t, x.log)
	require.Empty(t, x.kept(m, kept.Refused))
	require.Len(t, x.kept(m, kept.Dealing), 2)
}
