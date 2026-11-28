// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"crypto/ecdh"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The low-order check (x25519LowOrder) rejects exactly what X25519 itself
// finds of low order: a key whose shared secret with a key of this side is
// all zeros (RFC 7748, section 6.1). A key of this side is a multiple of 8,
// so that holds of every point of order dividing 8 and of no other, on the
// curve and on its twist, whatever the key. Each small-order encoding, with
// and without the top bit that RFC 7748 masks, is rejected by both; the
// values about p = 2^255−19, the small values, random 32-byte strings and
// keys made on the curve are rejected by the check only where X25519
// rejects them too.
func TestValidateRecipientPublicKey_LowOrderIsWhatX25519Finds(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	byX25519 := func(pub []byte) bool {
		key, err := ecdh.X25519().NewPublicKey(pub)
		require.NoError(t, err)
		_, err = probe.ECDH(key)
		return err != nil
	}
	checked := 0
	check := func(name string, pub []byte) {
		t.Helper()
		low := byX25519(pub)
		require.Equal(t, low, x25519LowOrder(pub), "%s %x: of low order to X25519: %v", name, pub, low)
		err := ValidateRecipientPublicKey(pub)
		require.Equal(t, low, err != nil, "%s %x: %v", name, pub, err)
		checked++
	}
	withTopBit := func(b [32]byte) []byte {
		b[31] |= 0x80
		return b[:]
	}
	lows := 0
	for i, e := range x25519SmallOrder {
		require.True(t, byX25519(e[:]), "entry %d of the list is of low order to X25519", i)
		check("a small-order encoding", e[:])
		check("a small-order encoding with the top bit", withTopBit(e))
		lows += 2
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	for d := int64(-40); d < 19; d++ {
		var le [32]byte
		be := new(big.Int).Add(p, big.NewInt(d)).Bytes()
		for i := range be {
			le[i] = be[len(be)-1-i]
		}
		check("p+d", le[:])
		check("p+d with the top bit", withTopBit(le))
	}
	for v := range 64 {
		le := [32]byte{byte(v)}
		check("a small value", le[:])
		check("a small value with the top bit", withTopBit(le))
	}
	for range 2000 {
		var b [32]byte
		_, err := rand.Read(b[:])
		require.NoError(t, err)
		check("random bytes", b[:])
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		check("a key made on the curve", k.PublicKey().Bytes())
	}
	require.Equal(t, 14, lows)
	t.Logf("%d keys held to X25519, %d of low order in the list", checked, lows)
}
