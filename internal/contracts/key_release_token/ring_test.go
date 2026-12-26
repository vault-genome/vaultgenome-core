// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package key_release_token

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// ringFixture is shareFixture released in turn 2 of the ring of the
// operator's policy serial 7.
func ringFixture() KeyReleaseToken {
	tok := shareFixture()
	tok.SchemaVersion = SchemaVersionRing
	tok.Ring = &Ring{PolicySerial: 7, PolicySHA256: bytes.Repeat([]byte{0xab}, sha256.Size), Turn: 2}
	return tok
}

// A token of shares released under a policy that names no fleet is what
// it was before a release could name a turn: schema 3, and the same bytes
// under the signature and on the wire. The two digests are those the tree
// before the change (1bac2a43) gives for shareFixture.
func TestKeyReleaseToken_ATokenOfSharesIsWhatItWas(t *testing.T) {
	t.Parallel()
	require.EqualValues(t, 3, SchemaVersionShares)
	tok := shareFixture()
	cb, err := tok.CanonicalBytes()
	require.NoError(t, err)
	sum := sha256.Sum256(cb)
	require.Equal(t, "4c0f31986af147ebae89225924fb39df125cb1225ca91830a697c0b5f9961184", hex.EncodeToString(sum[:]), "the bytes under the signature")
	raw, err := json.Marshal(tok)
	require.NoError(t, err)
	sum = sha256.Sum256(raw)
	require.Equal(t, "8a0ed9d63406d7a1a88025faef49b1a3a929afe2cf2da2ca28793a719af440c1", hex.EncodeToString(sum[:]), "the bytes on the wire")
	require.NotContains(t, string(raw), `"ring"`)
}

// A token of shares released in a turn of a fleet's ring (ADR 0044,
// decision 2) is a token of shares in everything, and names the
// operator's policy and the turn: it validates, travels as JSON and comes
// back the same, and the policy and the turn are under the signature.
func TestKeyReleaseToken_ATokenOfATurn(t *testing.T) {
	t.Parallel()
	require.EqualValues(t, 4, SchemaVersionRing)
	require.EqualValues(t, SchemaVersionRing, SchemaVersionMax)
	tok := ringFixture()
	require.NoError(t, tok.Validate())

	raw, err := json.Marshal(tok)
	require.NoError(t, err)
	var back KeyReleaseToken
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, tok, back)
	require.NoError(t, back.Validate())

	base, err := tok.CanonicalBytes()
	require.NoError(t, err)
	for name, edit := range map[string]func(r *Ring){
		"the turn":          func(r *Ring) { r.Turn = 3 },
		"turn 0":            func(r *Ring) { r.Turn = 0 },
		"the policy serial": func(r *Ring) { r.PolicySerial = 8 },
		"the policy digest": func(r *Ring) { r.PolicySHA256 = bytes.Repeat([]byte{0xcd}, sha256.Size) },
	} {
		edited := ringFixture()
		edit(edited.Ring)
		require.NoError(t, edited.Validate(), name)
		cb, err := edited.CanonicalBytes()
		require.NoError(t, err, name)
		require.NotEqual(t, base, cb, "%s is under the signature", name)
	}

	// It is a token of shares: what a token of shares is held to, it is.
	for name, tc := range map[string]struct {
		edit func(tok *KeyReleaseToken)
		want string
	}{
		"a key in it":                  {func(tok *KeyReleaseToken) { tok.Wrapped[0].Purpose, tok.Wrapped[0].Share = PurposeSealing, nil }, "purpose must be 5 (a share of a sealing key) in a schema-4 token"},
		"no share section":             {func(tok *KeyReleaseToken) { tok.Wrapped[0].Share = nil }, "wrapped[0].share required"},
		"nothing left of the decision": {func(tok *KeyReleaseToken) { tok.DecisionOpenMillis = 0 }, "decision_open_ms must be 1 to 86400000 in a token of shares"},
		"two shares of one sharing": {func(tok *KeyReleaseToken) {
			second := tok.Wrapped[0]
			share := *second.Share
			share.Index = 3
			second.Share = &share
			tok.Wrapped = append(tok.Wrapped, second)
		}, "is a second share of one sharing of key"},
	} {
		edited := ringFixture()
		tc.edit(&edited)
		require.ErrorContains(t, edited.Validate(), tc.want, name)
	}
}

// Signed by the custodian, a token of a turn verifies as signed and not
// with its turn changed.
func TestKeyReleaseToken_ATokenOfATurnIsSigned(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newAuthStore(t, kid)
	tok := ringFixture()
	tok.SigningKeyID = kid
	require.NoError(t, tok.SignWith(store))
	require.NoError(t, tok.VerifySignature(store))
	tok.Ring.Turn++
	requireRefusal(t, tok.VerifySignature(store), shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid)
}

// A token names a turn exactly when its schema says so, and names it in
// full: the policy by its serial and its digest.
func TestKeyReleaseToken_RingRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(tok *KeyReleaseToken)
		code string
		want string
	}{
		"schema 4 and no turn":          {func(tok *KeyReleaseToken) { tok.Ring = nil }, shared_errors.CodeRequiredFieldMissing, "ring required in a schema-4 token"},
		"a turn in a token of schema 3": {func(tok *KeyReleaseToken) { tok.SchemaVersion = SchemaVersionShares }, shared_errors.CodeCrossFieldInconsistent, "ring is a schema-4 section; a schema-3 token has none"},
		"a turn in a token of keys": {func(tok *KeyReleaseToken) {
			tok.SchemaVersion, tok.Wrapped, tok.DecisionOpenMillis = SchemaVersionCurrent, validFixture().Wrapped, 0
		}, shared_errors.CodeCrossFieldInconsistent, "ring is a schema-4 section; a schema-2 token has none"},
		"no policy serial":          {func(tok *KeyReleaseToken) { tok.Ring.PolicySerial = 0 }, shared_errors.CodeFieldValueInvalid, "ring.policy_serial is from 1"},
		"no policy digest":          {func(tok *KeyReleaseToken) { tok.Ring.PolicySHA256 = nil }, shared_errors.CodeFieldValueInvalid, "ring.policy_sha256 must be 32 bytes; got 0"},
		"a policy digest too short": {func(tok *KeyReleaseToken) { tok.Ring.PolicySHA256 = tok.Ring.PolicySHA256[:31] }, shared_errors.CodeFieldValueInvalid, "ring.policy_sha256 must be 32 bytes; got 31"},
	} {
		tok := ringFixture()
		tc.edit(&tok)
		err := tok.Validate()
		require.Error(t, err, name)
		require.Equal(t, tc.code, shared_errors.CodeOf(err), "%s: %v", name, err)
		require.Contains(t, err.Error(), tc.want, name)
		_, err = tok.CanonicalBytes()
		require.Error(t, err, "%s: what does not validate is not signed over", name)
	}

	// A schema this build does not know, and a ring section with a field
	// it does not know.
	tok := ringFixture()
	tok.SchemaVersion = SchemaVersionMax + 1
	require.Equal(t, shared_errors.CodeSchemaVersionUnsupported, shared_errors.CodeOf(tok.Validate()))
	raw, err := json.Marshal(ringFixture())
	require.NoError(t, err)
	var back KeyReleaseToken
	err = json.Unmarshal(bytes.Replace(raw, []byte(`"turn":2`), []byte(`"turn":2,"of":3`), 1), &back)
	require.Error(t, err)
	require.Equal(t, shared_errors.CodeFieldValueInvalid, shared_errors.CodeOf(err))
}
