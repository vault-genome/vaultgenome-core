// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"testing"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Unwrap refuses material that is no wrap of this form: too short to
// carry an ephemeral share, an ephemeral share that is a low-order point,
// a body too short to carry a nonce, and a private key of the wrong size.
func TestX25519KEM_UnwrapRefusals(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	priv, pub := newX25519(t)
	_, ephPub := newX25519(t)
	cases := []struct {
		name     string
		wrapped  []byte
		priv     []byte
		category shared_errors.Category
		code     string
		want     string
	}{
		{"no ephemeral share", pub[:31], priv, shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid, "too short"},
		{"empty", nil, priv, shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid, "too short"},
		{"low-order ephemeral share", append(make([]byte, RecipientKeySize), []byte("nonce-and-ciphertext-bytes")...), priv, shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid, "ECDH failed"},
		{"body shorter than a nonce", append(append([]byte(nil), ephPub...), 1, 2, 3, 4, 5), priv, shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid, "ciphertext too short"},
		{"no body at all", append([]byte(nil), ephPub...), priv, shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid, "ciphertext too short"},
		{"short private key", append(append([]byte(nil), ephPub...), make([]byte, 28)...), priv[:31], shared_errors.CategoryStructural, shared_errors.CodeFieldValueInvalid, "invalid recipient X25519 private key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := X25519KeyUnwrapper{}.Unwrap(tc.wrapped, tc.priv, []byte("aad"))
			require.Nil(t, out)
			require.Error(t, err)
			require.Equal(t, tc.category, shared_errors.CategoryOf(err))
			require.Equal(t, tc.code, shared_errors.CodeOf(err))
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// The AEAD layer only runs under a key HKDF derived (32 bytes); any other
// key length is a programming error it refuses rather than hides.
func TestAEAD_RefusesKeysAESCannotUse(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	for _, n := range []int{0, 5, 31, 33} {
		key := make([]byte, n)
		opened, err := aeadOpen(key, make([]byte, 40), []byte("aad"))
		require.Nil(t, opened, "key length %d", n)
		require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err), "key length %d", n)
		require.ErrorContains(t, err, "aes init failed", "key length %d", n)
	}

	_, err := aeadOpen(make([]byte, 32), make([]byte, 12), []byte("aad"))
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err), "a nonce with no tag behind it")
}
