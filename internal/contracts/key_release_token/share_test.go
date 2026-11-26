// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package key_release_token

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// shareFixture is a token of one share: custodian 2's share of a genome
// key, of a sharing two shares give back, released under a decision that
// stays open ten more minutes.
func shareFixture() KeyReleaseToken {
	tok := validFixture()
	tok.SchemaVersion = SchemaVersionShares
	tok.DecisionOpenMillis = 600_000
	tok.Wrapped = []WrappedKey{{
		KeyID:      ids.KeyID("genome-aaaaaaaaaaaa-g7-bbbbbbbbbbbb"),
		Purpose:    PurposeSealingShare,
		Suite:      "hpke-x25519-v2",
		Ciphertext: []byte{0x01, 0x02, 0x03, 0x04},
		AAD:        []byte{0xAA, 0xBB, 0xCC},
		Share: &Share{
			Scheme:      "shamir-pedersen-p384-v1",
			Index:       2,
			Commitments: [][]byte{bytes.Repeat([]byte{0x02}, 49), bytes.Repeat([]byte{0x03}, 49)},
		},
	}}
	return tok
}

// A second share of one sharing of a key is found in one look, however
// many shares a token carries: Validate runs before the signature is
// checked, and a token of N shares of one key costs it N looks, not N²
// comparisons of their commitments (finding A8-6). 100 000 shares of one
// key, each of a sharing of its own, validate in well under the time the
// comparisons would take; one more, of a sharing among them, is found.
func TestKeyReleaseToken_ManySharesOfOneKeyCostOneLookEach(t *testing.T) {
	tok := shareFixture()
	first := tok.Wrapped[0]
	const n = 100_000
	tok.Wrapped = make([]WrappedKey, 0, n+1)
	for i := range n {
		w := first
		share := *first.Share
		c := bytes.Repeat([]byte{0x02}, 49)
		binary.BigEndian.PutUint32(c[1:], uint32(i))
		share.Commitments = [][]byte{c, first.Share.Commitments[1]}
		w.Share = &share
		tok.Wrapped = append(tok.Wrapped, w)
	}
	start := time.Now()
	require.NoError(t, tok.Validate())
	took := time.Since(start)
	require.Less(t, took, 5*time.Second, "%d shares of one key took %s to validate", n, took)
	second := tok.Wrapped[n/2]
	share := *second.Share
	share.Index = 3
	second.Share = &share
	tok.Wrapped = append(tok.Wrapped, second)
	require.ErrorContains(t, tok.Validate(), "is a second share of one sharing of key")
}

// Two sharings of one key whose commitments run into the same bytes, split
// in other places, are two sharings: each commitment is named with its
// length (finding A8-6).
func TestKeyReleaseToken_SharingsAreNamedByEachCommitment(t *testing.T) {
	tok := shareFixture()
	first := tok.Wrapped[0]
	run := bytes.Repeat([]byte{0x02}, 98)
	for _, split := range []int{49, 48} {
		w := first
		share := *first.Share
		share.Commitments = [][]byte{run[:split], run[split:]}
		w.Share = &share
		tok.Wrapped = append(tok.Wrapped, w)
	}
	tok.Wrapped = tok.Wrapped[1:]
	require.NoError(t, tok.Validate(), "two sharings taken for one")
}

// A token of whole keys is what it was before a token could carry shares:
// schema 2, and the same bytes under the signature and on the wire. The
// two digests are those the tree before ADR 0042 (8af6566b) gives for
// validFixture.
func TestKeyReleaseToken_ATokenOfKeysIsWhatItWas(t *testing.T) {
	t.Parallel()
	require.EqualValues(t, 2, SchemaVersionCurrent)
	tok := validFixture()
	cb, err := tok.CanonicalBytes()
	require.NoError(t, err)
	sum := sha256.Sum256(cb)
	require.Equal(t, "5623ae8016f4c7175490ccdc80832e910a1b0973492f0f6d4601f2f7360fe161", hex.EncodeToString(sum[:]), "the bytes under the signature")
	raw, err := json.Marshal(tok)
	require.NoError(t, err)
	sum = sha256.Sum256(raw)
	require.Equal(t, "0a0f22b5765fa070899b8d997f8a07696b43e45bcf2fb6c1bf70211fe8dce9b0", hex.EncodeToString(sum[:]), "the bytes on the wire")
	require.NotContains(t, string(raw), `"share"`)
	require.NotContains(t, string(raw), `"decision_open_ms"`)
}

// A token of shares validates, travels as JSON and comes back the same,
// and its share section is under the signature: the index, the scheme
// and every commitment.
func TestKeyReleaseToken_ATokenOfShares(t *testing.T) {
	t.Parallel()
	tok := shareFixture()
	require.NoError(t, tok.Validate())

	raw, err := json.Marshal(tok)
	require.NoError(t, err)
	var back KeyReleaseToken
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, tok, back)
	require.NoError(t, back.Validate())

	base, err := tok.CanonicalBytes()
	require.NoError(t, err)
	for name, edit := range map[string]func(s *Share){
		"the index":        func(s *Share) { s.Index = 3 },
		"the scheme":       func(s *Share) { s.Scheme = "shamir-pedersen-p384-v2" },
		"a commitment":     func(s *Share) { s.Commitments[1] = bytes.Repeat([]byte{0x04}, 49) },
		"their order":      func(s *Share) { s.Commitments[0], s.Commitments[1] = s.Commitments[1], s.Commitments[0] },
		"one more of them": func(s *Share) { s.Commitments = append(s.Commitments, bytes.Repeat([]byte{0x05}, 49)) },
	} {
		edited := shareFixture()
		edit(edited.Wrapped[0].Share)
		cb, err := edited.CanonicalBytes()
		require.NoError(t, err, name)
		require.NotEqual(t, base, cb, "%s is under the signature", name)
	}
	// How long the decision stays open is under the signature too.
	longer := shareFixture()
	longer.DecisionOpenMillis++
	cb, err := longer.CanonicalBytes()
	require.NoError(t, err)
	require.NotEqual(t, base, cb, "what is left of the decision is under the signature")

	// One custodian's shares of two keys in one token: of two generations.
	two := shareFixture()
	second := two.Wrapped[0]
	second.KeyID = ids.KeyID("genome-cccccccccccc-g6-dddddddddddd")
	share := *second.Share
	second.Share = &share
	two.Wrapped = append(two.Wrapped, second)
	require.NoError(t, two.Validate())

	// One custodian's shares of two sharings of one key: during a
	// re-dealing, the old one and the new.
	sharings := shareFixture()
	other := sharings.Wrapped[0]
	otherShare := *other.Share
	otherShare.Commitments = [][]byte{bytes.Repeat([]byte{0x06}, 49), bytes.Repeat([]byte{0x07}, 49)}
	other.Share = &otherShare
	sharings.Wrapped = append(sharings.Wrapped, other)
	require.NoError(t, sharings.Validate())
}

// Signed by the custodian, a token of shares verifies as signed and not
// with its share's index changed.
func TestKeyReleaseToken_ATokenOfSharesIsSigned(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newAuthStore(t, kid)
	tok := shareFixture()
	tok.SigningKeyID = kid
	require.NoError(t, tok.SignWith(store))
	require.NoError(t, tok.VerifySignature(store))
	tok.Wrapped[0].Share.Index = 1
	requireRefusal(t, tok.VerifySignature(store), shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid)
}

// A token holds keys or shares, never both, and a share says in full
// which share it is.
func TestKeyReleaseToken_ShareRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(tok *KeyReleaseToken)
		code string
		want string
	}{
		"a share in a token of keys": {func(tok *KeyReleaseToken) { tok.SchemaVersion = SchemaVersionCurrent }, shared_errors.CodeFieldValueInvalid, "purpose must be 3 (sealing)"},
		"a share section on a key": {func(tok *KeyReleaseToken) {
			tok.SchemaVersion, tok.Wrapped[0].Purpose = SchemaVersionCurrent, PurposeSealing
		}, shared_errors.CodeCrossFieldInconsistent, "a token of keys has none"},
		"a key in a token of shares": {func(tok *KeyReleaseToken) {
			tok.Wrapped[0].Purpose, tok.Wrapped[0].Share = PurposeSealing, nil
		}, shared_errors.CodeFieldValueInvalid, "purpose must be 5 (a share of a sealing key) in a schema-3 token"},
		"a key beside a share": {func(tok *KeyReleaseToken) {
			tok.Wrapped = append(tok.Wrapped, validFixture().Wrapped[0])
		}, shared_errors.CodeFieldValueInvalid, "wrapped[1].purpose must be 5"},
		"no share section":    {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share = nil }, shared_errors.CodeRequiredFieldMissing, "wrapped[0].share required"},
		"no scheme":           {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share.Scheme = "" }, shared_errors.CodeRequiredFieldMissing, "share.scheme required"},
		"an index of zero":    {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share.Index = 0 }, shared_errors.CodeFieldValueInvalid, "share.index is from 1"},
		"one commitment":      {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share.Commitments = tok.Wrapped[0].Share.Commitments[:1] }, shared_errors.CodeFieldValueInvalid, "a sharing has at least two; got 1"},
		"no commitments":      {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share.Commitments = nil }, shared_errors.CodeFieldValueInvalid, "a sharing has at least two; got 0"},
		"an empty commitment": {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share.Commitments[1] = nil }, shared_errors.CodeRequiredFieldMissing, "share.commitments[1] is empty"},
		"two shares of one sharing of one key": {func(tok *KeyReleaseToken) {
			second := tok.Wrapped[0]
			share := *second.Share
			share.Index = 3
			second.Share = &share
			tok.Wrapped = append(tok.Wrapped, second)
		}, shared_errors.CodeCrossFieldInconsistent, "is a second share of one sharing of key"},
		"nothing left of the decision":          {func(tok *KeyReleaseToken) { tok.DecisionOpenMillis = 0 }, shared_errors.CodeFieldValueInvalid, "decision_open_ms must be 1 to 86400000 in a token of shares"},
		"a decision open for less than nothing": {func(tok *KeyReleaseToken) { tok.DecisionOpenMillis = -1 }, shared_errors.CodeFieldValueInvalid, "decision_open_ms must be 1 to 86400000 in a token of shares"},
		"a decision open for more than a day":   {func(tok *KeyReleaseToken) { tok.DecisionOpenMillis = MaxDecisionOpenMillis + 1 }, shared_errors.CodeFieldValueInvalid, "got 86400001"},
		"a key under a decision's life": {func(tok *KeyReleaseToken) {
			tok.SchemaVersion, tok.Wrapped = SchemaVersionCurrent, validFixture().Wrapped
		}, shared_errors.CodeCrossFieldInconsistent, "decision_open_ms is a schema-3 field; a token of keys has none"},
		"no suite":      {func(tok *KeyReleaseToken) { tok.Wrapped[0].Suite = "" }, shared_errors.CodeRequiredFieldMissing, "suite required from schema 2"},
		"no ciphertext": {func(tok *KeyReleaseToken) { tok.Wrapped[0].Ciphertext = nil }, shared_errors.CodeRequiredFieldMissing, "ciphertext required"},
		"no aad":        {func(tok *KeyReleaseToken) { tok.Wrapped[0].AAD = nil }, shared_errors.CodeRequiredFieldMissing, "aad required"},
	} {
		tok := shareFixture()
		tc.edit(&tok)
		err := tok.Validate()
		require.Error(t, err, name)
		require.Equal(t, tc.code, shared_errors.CodeOf(err), "%s: %v", name, err)
		require.Contains(t, err.Error(), tc.want, name)
		_, err = tok.CanonicalBytes()
		require.Error(t, err, "%s: what does not validate is not signed over", name)
	}

	// A schema this build does not know, and a share section with a field it does not know.
	tok := shareFixture()
	tok.SchemaVersion = SchemaVersionShares + 1
	require.Equal(t, shared_errors.CodeSchemaVersionUnsupported, shared_errors.CodeOf(tok.Validate()))
	raw, err := json.Marshal(shareFixture())
	require.NoError(t, err)
	var back KeyReleaseToken
	err = json.Unmarshal(bytes.Replace(raw, []byte(`"index":2`), []byte(`"index":2,"of":3`), 1), &back)
	require.Error(t, err)
	require.Equal(t, shared_errors.CodeFieldValueInvalid, shared_errors.CodeOf(err))
}
