// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// anotherMachineOfTheImage is a machine that runs the image of the
// fixture's destination under a chip of its own: it attests the same
// measurement, with another key.
func anotherMachineOfTheImage(t *testing.T) *tee.Simulated {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	other, err := tee.NewSimulated([]byte("vault-genome-destination-test"), seed)
	require.NoError(t, err)
	return other
}

// noKind is a registry that verifies no kind of TEE.
func noKind(t *testing.T) *tee.Registry {
	t.Helper()
	r, err := tee.NewRegistry(nil)
	require.NoError(t, err)
	return r
}

// A release may be held to one machine. The verifier a request carries
// stands in the place of the registry's verifier for the destination's
// kind: the destination's report is held to it, and to nothing wider.
func TestCoordinateRestore_TheVerifierOfOneMachine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// The registry verifies the destination, and would release to it. The
	// request names another machine of the same image: the destination's
	// report is not that machine's, and no key leaves.
	f := makeFixture(t)
	other := anotherMachineOfTheImage(t)
	require.Equal(t, f.destMeasure, other.Measurement(), "the same image attests the same measurement")
	req := validRequest(f)
	req.Verifier = tee.NewSimulatedVerifier(other.PublicKey(), f.destMeasure)
	_, err := f.coord.CoordinateRestore(ctx, req)
	requireRefusedBeforeRelease(t, f, err)

	// The registry verifies no kind of TEE. A request that carries no
	// verifier names a kind it cannot verify, and is refused before
	// anything is recorded; a request that carries the verifier of the
	// destination's machine is released on that verifier's word.
	f = makeFixture(t)
	bare := *f.coord
	bare.verifiers = noKind(t)
	_, err = bare.CoordinateRestore(ctx, validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), "got %v", err)
	require.Empty(t, f.auditChain.events)

	req = validRequest(f)
	req.Verifier = tee.NewSimulatedVerifier(f.destProducer.PublicKey(), f.destMeasure)
	res, err := bare.CoordinateRestore(ctx, req)
	require.NoError(t, err)
	require.Equal(t, []byte(f.destMeasure), []byte(res.DestinationMeasurement))
	require.Len(t, f.transport.sentTokens, 1)
	rel, err := FindAuthorizedRelease(auditEvents(f), req.DecisionID)
	require.NoError(t, err)
	require.Equal(t, []byte(f.destMeasure), []byte(rel.DestinationMeasurement))
}

// The receipt of a restore is held to the same one machine: a receipt
// signed by another machine of the image the key went to does not confirm
// the restore, and the registry is not asked when the request carries the
// machine's verifier.
func TestConfirmRestore_TheVerifierOfOneMachine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := makeFixture(t)
	rel := released(t, f)
	other := anotherMachineOfTheImage(t)
	theMachine := tee.NewSimulatedVerifier(f.destProducer.PublicKey(), f.destMeasure)
	confirm := func(c *Coordinator, signer tee.Producer, verifier tee.Verifier) (ConfirmResult, error) {
		c.receipts = &fakeReceipts{signed: sign(t, receiptFor(rel, "dek-1"), signer)}
		return c.ConfirmRestore(ctx, ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1", Verifier: verifier, Expect: expected()})
	}
	before := len(f.auditChain.events)

	// Signed by another machine of the image; held to the machine the key
	// went to: refused, and nothing recorded.
	_, err := confirm(f.coord, other, theMachine)
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "got %v", err)
	require.Len(t, f.auditChain.events, before)

	// Signed by the destination the registry verifies; the request names
	// another machine: the request's verifier is the one asked.
	_, err = confirm(f.coord, f.destProducer, tee.NewSimulatedVerifier(other.PublicKey(), f.destMeasure))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "got %v", err)
	require.Len(t, f.auditChain.events, before)

	// A registry that verifies no kind: with no verifier in the request
	// nothing is confirmed; with the machine's, the restore is.
	bare := *f.coord
	bare.verifiers = noKind(t)
	_, err = confirm(&bare, f.destProducer, nil)
	require.Error(t, err)
	require.Len(t, f.auditChain.events, before)
	res, err := confirm(&bare, f.destProducer, theMachine)
	require.NoError(t, err)
	require.True(t, res.MatchedOperatorBundle)
	require.Len(t, f.auditChain.events, before+1)
	require.Equal(t, audit_event.KindCrossCloudRestoreCompleted, f.auditChain.events[before].Kind)
}
