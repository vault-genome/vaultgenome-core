// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// newDefaultRecipient makes a recipient key under the suite the default
// policy writes — X25519 normally, P-384 under fips140=only (ADR 0030).
func newDefaultRecipient(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv, pub, err := DefaultSuitePolicy().Writes().GenerateRecipientKey()
	require.NoError(t, err)
	return priv, pub
}

func newX25519(t *testing.T) (priv, pub []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return k.Bytes(), k.PublicKey().Bytes()
}

// A DEK that release 0.6.1 wrapped under x25519-kem-v1, with the private key
// it was wrapped to. This build opens such a wrap and makes none.
const (
	wrappedDEK  = "a-32-byte-data-encryption-key!!!"
	wrappedAAD  = "token=abc|kid=1"
	wrappedPriv = "1111111111111111111111111111111111111111111111111111111111111111"
	wrappedHex  = "5070127b0190fb7d43d41e08944ac1b089cad7331a859116f7c3476ed98f7a4a" +
		"e3e818e3485f5abc6bf39dca28da639b1b3a1a15985c7b938db525908cbc8057" +
		"125e5a6cd502839e7d67f920f6c47ad13f13d62ded26533573d66445"
)

func wrappedBy061(t *testing.T) (wrapped, priv []byte) {
	t.Helper()
	wrapped, err := hex.DecodeString(wrappedHex)
	require.NoError(t, err)
	priv, err = hex.DecodeString(wrappedPriv)
	require.NoError(t, err)
	return wrapped, priv
}

func TestX25519KEM_OpensWhatWasWrapped(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	wrapped, priv := wrappedBy061(t)
	got, err := X25519KeyUnwrapper{}.Unwrap(wrapped, priv, []byte(wrappedAAD))
	require.NoError(t, err)
	require.Equal(t, wrappedDEK, string(got))
}

func TestX25519KEM_WrongPrivateKeyFails(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	wrapped, _ := wrappedBy061(t)
	otherPriv, _ := newX25519(t)
	_, err := X25519KeyUnwrapper{}.Unwrap(wrapped, otherPriv, []byte(wrappedAAD))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
}

func TestX25519KEM_TamperFails(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	wrapped, priv := wrappedBy061(t)
	// The ephemeral key, the nonce, the ciphertext and the tag.
	for _, at := range []int{0, RecipientKeySize, RecipientKeySize + 12, len(wrapped) - 1} {
		tampered := append([]byte(nil), wrapped...)
		tampered[at] ^= 0x01
		_, err := X25519KeyUnwrapper{}.Unwrap(tampered, priv, []byte(wrappedAAD))
		require.Error(t, err, "byte %d", at)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "byte %d", at)
	}
}

func TestX25519KEM_WrongAADFails(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	wrapped, priv := wrappedBy061(t)
	_, err := X25519KeyUnwrapper{}.Unwrap(wrapped, priv, []byte("token=abc|kid=2"))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
}

func TestValidateRecipientPublicKey(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	_, pub := newX25519(t)
	require.NoError(t, ValidateRecipientPublicKey(pub))

	for name, bad := range map[string][]byte{
		"empty":   nil,
		"short":   pub[:31],
		"long":    append(append([]byte(nil), pub...), 0),
		"zero":    make([]byte, 32), // low-order point
		"order-8": {0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
		"one":     append([]byte{1}, make([]byte, 31)...), // order-1 point
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, ValidateRecipientPublicKey(bad))
		})
	}
}
