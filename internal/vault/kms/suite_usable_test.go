// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// A key a suite accepts as a recipient's is one it can wrap to. Whoever
// takes a key from another party — a destination's, a custodian's for its
// next share — holds it to ValidateRecipientPublicKey once, and wraps to
// it later, when a refusal costs what was to be wrapped: a sentinel that
// took a custodian's word for such a key sealed nothing from then on. The
// hybrid of ML-KEM-768 and X25519 carries an X25519 point in the last 32
// bytes of its key, and a point of low order there fails every
// encapsulation, as it does in a bare X25519 key.
func TestSuite_AKeyTheSuiteAcceptsIsOneItWrapsTo(t *testing.T) {
	t.Parallel()
	if !SuiteHPKEX25519.Available() {
		t.Skip("X25519 is unavailable under fips140=only (ADR 0030)")
	}
	for _, s := range AllSuites() {
		sp, err := s.spec()
		require.NoError(t, err)
		_, pub, err := s.GenerateRecipientKey()
		require.NoError(t, err)
		accepted, refused := 0, 0
		for i, low := range x25519SmallOrder {
			for _, top := range []byte{0, 0x80} {
				k := bytes.Clone(pub)
				copy(k[len(k)-32:], low[:])
				k[len(k)-1] |= top
				if err := s.ValidateRecipientPublicKey(k); err != nil {
					refused++
					continue
				}
				accepted++
				if sp.readOnly {
					continue
				}
				_, err := s.Wrap("a share", []byte("what is wrapped"), k, []byte("aad"))
				require.NoError(t, err, "%s accepts a key that ends in the small-order point %d (top bit %#x) and cannot wrap to it", s, i, top)
			}
		}
		// Where the last 32 bytes are an X25519 point, none of low order is
		// a key of the suite.
		switch s {
		case SuiteHPKEX25519, SuiteHPKEX25519V1, SuiteHPKEXWing, SuiteHPKEXWingV1:
			require.Zero(t, accepted, "%s accepts %d keys whose X25519 point is of low order", s, accepted)
			require.Equal(t, 2*len(x25519SmallOrder), refused, s)
		}
	}
}
