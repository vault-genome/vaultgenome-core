// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// signedHandshakeAt is the fixture's signed handshake for requestID, made
// at the moment given by its signer's clock.
func signedHandshakeAt(t *testing.T, f *receiverFixture, requestID ids.RequestID, at stdtime.Time) cchr.CrossCloudHandshakeRequest {
	t.Helper()
	req := signedHandshake(t, f.source, f.sourceKID, requestID, tee.ProviderSimulated, mustRandomBytes(t, tee.NonceMinBytes))
	req.InitiatedAt, req.Signature = at, []byte{0x00}
	require.NoError(t, req.SignWith(f.source))
	return req
}

// One signer — faulty, or whose key is another's — keeps no other from a
// handshake (finding A8-2): each signer has a part of the table of the
// handshakes outstanding. Custodian one holds as many outstanding as the
// table once held for all; custodian two's is answered all the same, and
// custodian one's next takes the place of its own oldest.
func TestHandleHandshakeRequest_OneSignerKeepsNoOtherFromAHandshake(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	one, two := &faulty{f: f, index: 1}, &faulty{f: f, index: 2}
	for range DefaultMaxPending {
		_, _, _, err := one.handshake(t)
		require.NoError(t, err)
	}
	_, _, _, err := two.handshake(t)
	require.NoError(t, err, "custodian two, with custodian one's handshakes outstanding")
	_, _, _, err = one.handshake(t)
	require.NoError(t, err, "custodian one's next")
	require.Equal(t, DefaultMaxPending+1, f.receiver.Outstanding())
}

// A request is answered once (finding A8-2): sent again after its
// handshake was used, it is refused, and takes no place in the table. It
// is remembered for twice the life of a handshake: one made four minutes
// ahead of the destination's clock is answerable for nine, and sent again
// eight minutes after its answer it is refused still. Forgotten, it is too
// old by then to be answered.
func TestHandleHandshakeRequest_ARequestIsAnsweredOnce(t *testing.T) {
	t.Parallel()
	f := makeReceiverFixture(t)
	req := signedHandshake(t, f.source, f.sourceKID, "xcc-req-test-1", tee.ProviderSimulated, mustRandomBytes(t, tee.NonceMinBytes))
	resp, err := f.receiver.HandleHandshakeRequest(req)
	require.NoError(t, err)
	n, err := f.receiver.HandleKeyReleaseToken(f.signedToken(t, tokenSpec{recipientPub: resp.RecipientPublicKey, keys: oneKey(t)}))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	_, err = f.receiver.HandleHandshakeRequest(req)
	require.ErrorContains(t, err, `request "xcc-req-test-1" was answered here before`)
	requireIntegrity(t, err)
	require.Zero(t, f.receiver.Outstanding())
	ahead := signedHandshakeAt(t, f, "xcc-req-ahead", f.clock.Now().Add(4*stdtime.Minute))
	_, err = f.receiver.HandleHandshakeRequest(ahead)
	require.NoError(t, err)
	f.clock.Step(8 * stdtime.Minute)
	_, err = f.receiver.HandleHandshakeRequest(ahead)
	require.ErrorContains(t, err, `request "xcc-req-ahead" was answered here before`)
	f.clock.Step(2*DefaultPendingTTL + stdtime.Second)
	_, err = f.receiver.HandleHandshakeRequest(req)
	require.ErrorContains(t, err, "a request is answered within")
}

// A request is answered within the life of a handshake of when its signer
// says it was made (finding A8-2): one ten minutes old, or ten minutes
// ahead of this destination's clock, is not — an operational refusal,
// which the signer meets by asking again; four minutes apart either way,
// it is.
func TestHandleHandshakeRequest_ARequestTooOldOrTooNewIsNotAnswered(t *testing.T) {
	t.Parallel()
	f := makeReceiverFixture(t)
	for name, c := range map[string]struct {
		apart    stdtime.Duration
		answered bool
	}{
		"made ten minutes before":  {-10 * stdtime.Minute, false},
		"made ten minutes after":   {10 * stdtime.Minute, false},
		"made four minutes before": {-4 * stdtime.Minute, true},
		"made four minutes after":  {4 * stdtime.Minute, true},
	} {
		_, err := f.receiver.HandleHandshakeRequest(signedHandshakeAt(t, f, ids.RequestID("xcc-req-"+name), f.clock.Now().Add(c.apart)))
		if c.answered {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorContains(t, err, "a request is answered within 5m0s of when it was made", name)
		require.True(t, errors.Is(err, errors.CategoryOperational), name)
		require.Equal(t, errors.CodeSessionExpired, errors.CodeOf(err), name)
	}
}
