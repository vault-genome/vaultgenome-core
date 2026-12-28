// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// What is remembered of one signer's requests is bounded (MaxAnswered):
// past it, no more of its requests are answered until the oldest are
// forgotten, twice the life of a handshake after they were answered.
func TestHandleHandshakeRequest_WhatIsRememberedOfOneSignerIsBounded(t *testing.T) {
	t.Parallel()
	f := makeReceiverFixture(t, func(c *Config) { c.MaxAnswered = 2 })
	f.handshake(t, "xcc-req-1")
	f.handshake(t, "xcc-req-2")
	_, err := f.receiver.HandleHandshakeRequest(signedHandshakeAt(t, f, "xcc-req-3", f.clock.Now()))
	require.ErrorContains(t, err, "2 requests signed under")
	require.True(t, errors.Is(err, errors.CategoryOperational))
	require.Equal(t, errors.CodeResourceExhausted, errors.CodeOf(err))
	f.clock.Step(2*DefaultPendingTTL + stdtime.Second)
	_, err = f.receiver.HandleHandshakeRequest(signedHandshakeAt(t, f, "xcc-req-4", f.clock.Now()))
	require.NoError(t, err, "a request made now, the first two forgotten")

	// The bound is each signer's: custodian one at it, custodian two is
	// answered.
	g := makeCustodyFixture(t, func(c *Config) { c.MaxAnswered = 2 })
	one, two := &faulty{f: g, index: 1}, &faulty{f: g, index: 2}
	for range 2 {
		_, _, _, err := one.handshake(t)
		require.NoError(t, err)
	}
	_, _, _, err = one.handshake(t)
	require.ErrorContains(t, err, "2 requests signed under")
	_, _, _, err = two.handshake(t)
	require.NoError(t, err, "custodian two, custodian one at its bound")
}
