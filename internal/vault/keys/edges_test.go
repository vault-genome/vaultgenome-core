// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// A witness signs as the authority and the audit log do, however its key
// came: made here, given, from a seed, or derived for a tenant.
func TestSigning_EveryPurposeEveryWay(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{7}, crypto.Ed25519SeedSize)
	for _, purpose := range []Purpose{PurposeSigningAuthority, PurposeSigningAudit, PurposeSigningWitness} {
		s := newStore(t)
		_, err := s.GenerateSigning("made", purpose)
		require.NoError(t, err)
		_, err = s.RegisterSigningFromSeed("seeded", purpose, seed)
		require.NoError(t, err)
		derived, err := s.DeriveTenantSigning("seeded", "acme-bank", purpose)
		require.NoError(t, err)
		for _, kid := range []ids.KeyID{"made", "seeded", derived.KeyID} {
			sig, err := s.Sign(kid, purpose, []byte("a tree head"))
			require.NoError(t, err)
			vk, err := s.Resolve(kid, purpose)
			require.NoError(t, err)
			require.NoError(t, vk.Verify([]byte("a tree head"), sig))
		}
	}
}

// What a tenant's keys are derived to is fixed: another answer would leave
// every tenant without what was sealed, and with a key that nobody pinned.
// The answers here were computed from RFC 5869 and RFC 8032 by other code.
func TestTenantDerivation_KnownAnswers(t *testing.T) {
	t.Parallel()
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	s := newStore(t)
	require.NoError(t, s.RegisterSealing("master-seal", master))
	kid, err := s.DeriveTenantSealing("master-seal", "acme-bank")
	require.NoError(t, err)
	require.Equal(t, "9cf448a3562b2738a6550db9a5d06206de4c6db8baf99ae965a08f461c0da8ee", hex.EncodeToString(s.sealing[kid].Material))

	_, err = s.RegisterSigningFromSeed("master-sign", PurposeSigningAudit, master)
	require.NoError(t, err)
	vk, err := s.DeriveTenantSigning("master-sign", "acme-bank", PurposeSigningAudit)
	require.NoError(t, err)
	require.Equal(t, "29c6e7ed1c9a656b6413ac27464fda27fcb64530d816e81a158ea0019c7c05e9", hex.EncodeToString(vk.PublicKey))
}

// Every byte of a tenant's name is held to the letters, digits, - and _: the
// first one, and those that stand beside the letters in the table.
func TestTenantID_EveryByteIsHeld(t *testing.T) {
	t.Parallel()
	for b := range 256 {
		c := byte(b)
		good := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		for _, name := range []string{string([]byte{c}), string([]byte{c, 'a'}), string([]byte{'a', c})} {
			require.Equal(t, good, TenantID(name).IsValid(), "%q", name)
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
	_, err = s.GenerateSigningSuite("master", PurposeSigningAuthority, crypto.SuiteECDSAP384SHA384)
	require.NoError(t, err)
	_, err = s.DeriveTenantSigning("master", "acme-bank", PurposeSigningAuthority)
	require.ErrorContains(t, err, `needs a seed-form master; "ecdsa-p384-sha384" has none`)
	require.ErrorContains(t, VerifyingKey{}.Verify(nil, nil), "verifying key names no signature suite")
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
	_, err = s.RegisterSigningFromSeed("", PurposeSealing, nil)
	require.ErrorContains(t, err, "keys: KeyID required")
	_, err = s.RegisterSigningFromSeed("k", PurposeSealing, nil)
	require.ErrorContains(t, err, "keys: purpose must be a signing purpose")
	_, err = s.RegisterSigningFromSeed("k", PurposeSigningAudit, make([]byte, 31))
	require.ErrorContains(t, err, "keys: seed must be 32 bytes")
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
