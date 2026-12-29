// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keys

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// The authority and the audit log sign, whether the key was made here or
// came from a seed.
func TestSigning_EveryPurposeEveryWay(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{7}, crypto.Ed25519SeedSize)
	for _, purpose := range []Purpose{PurposeSigningAuthority, PurposeSigningAudit} {
		s := newStore(t)
		_, err := s.GenerateSigning("made", purpose)
		require.NoError(t, err)
		_, err = s.RegisterSigningFromSeed("seeded", purpose, seed)
		require.NoError(t, err)
		for _, kid := range []ids.KeyID{"made", "seeded"} {
			sig, err := s.Sign(kid, purpose, []byte("a record"))
			require.NoError(t, err)
			vk, err := s.Resolve(kid, purpose)
			require.NoError(t, err)
			require.NoError(t, vk.VerifyRecord("", []byte("a record"), sig))
		}
	}
}

func TestRefusals_NameWhatIsMissing(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	_, err := RecordAlg(s, "no-such-key")
	require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(err))
	_, err = s.RegisterSigningKey("k", PurposeSigningAuthority, &crypto.SigningKey{})
	require.ErrorContains(t, err, "signing key required")
	require.ErrorContains(t, VerifyingKey{}.VerifyRecord("", nil, nil), "verifying key names no signature suite")
	_, err = s.Sign("no-such-key", PurposeSigningAudit, nil)
	require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(err))
	require.ErrorContains(t, err, "unknown kid on sign")
	wiped, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	wiped.Zeroize()
	_, err = s.RegisterSigningKey("k", PurposeSigningAuthority, wiped)
	require.ErrorContains(t, err, "signing key has no public key")
	if missing := crypto.SuiteMLDSA87.Available(); missing != nil { // on the certified module
		_, err = s.GenerateSigningSuite("k", PurposeSigningAuthority, crypto.SuiteMLDSA87)
		require.EqualError(t, err, missing.Error())
	}

	// Where more than one thing is wrong the first is named.
	_, err = s.RegisterSigningKey("", PurposeSealing, nil)
	require.ErrorContains(t, err, "keys: KeyID required")
	_, err = s.RegisterSigningKey("k", PurposeSealing, nil)
	require.ErrorContains(t, err, "keys: purpose must be a signing purpose")
	_, err = s.RegisterSigningFromSeed("k", PurposeSigningAudit, make([]byte, 31))
	require.ErrorContains(t, err, "seed must be 32 bytes")
}

// Where there are no random numbers there is no key, and not one of zeros.
func TestGenerateSealing_NoKeyWithoutRandomNumbers(t *testing.T) { // alone: no other test has them meanwhile
	was := rand.Reader
	t.Cleanup(func() { rand.Reader = was })
	rand.Reader = iotest.ErrReader(errors.New("nothing to read"))
	s := newStore(t)
	require.ErrorContains(t, s.GenerateSealing("genome"), "sealing key RNG failed")
	require.Empty(t, s.sealing)
}

// A key is wiped where it lies, not only forgotten.
func TestInMemoryStore_WhatIsForgottenIsWiped(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	require.NoError(t, s.RegisterSealing("genome", bytes.Repeat([]byte{7}, crypto.AES256KeySize)))
	material := s.sealing["genome"].Material
	require.True(t, s.EraseSealing("genome"))
	require.Equal(t, make([]byte, crypto.AES256KeySize), material)

	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	_, err = s.RegisterSigningKey("k", PurposeSigningAuthority, key)
	require.NoError(t, err)
	s.Zeroize()
	require.Empty(t, key.Seed())
	_, err = key.Sign([]byte("a record"))
	require.ErrorContains(t, err, "empty signing key")
}
