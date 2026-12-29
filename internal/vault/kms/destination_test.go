// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	stdtime "time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Whose doing an error is, by the mark it carries (DestinationError).
const (
	itsOwn     = "this authority's own"
	itsAnswer  = "the destination's answer"
	itsTEESaid = "the destination's TEE's word"
)

func doingOf(err error) string {
	var of *DestinationError
	switch {
	case !errors.As(err, &of):
		return itsOwn
	case of.Attested:
		return itsTEESaid
	}
	return itsAnswer
}

// An error of a release says whose doing it is: what the destination
// answered or did not answer, and what its TEE attested, are its own; this
// authority's log, its nonce, its share and its keys are not. The mark
// changes nothing of the error it is on.
func TestCoordinateRestore_WhoseDoingItsErrorIs(t *testing.T) {
	t.Parallel()
	denyAll, err := NewAllowListPolicy("deny-all-v1", map[tee.Provider][][]byte{})
	require.NoError(t, err)
	unreachable := errors.New("network unreachable")
	for name, tc := range map[string]struct {
		does func(f *fixture, req *CoordinationRequest)
		want string
		of   shared_errors.Category
	}{
		"it does not answer the handshake": {func(f *fixture, _ *CoordinationRequest) { f.transport.handshakeErr = unreachable }, itsAnswer, shared_errors.CategoryOperational},
		"it answers with no evidence":      {func(f *fixture, _ *CoordinationRequest) { f.transport.emptyEvidence = true }, itsAnswer, shared_errors.CategoryIntegrity},
		"it presents no key":               {func(f *fixture, _ *CoordinationRequest) { f.transport.withholdKey = true }, itsAnswer, shared_errors.CategoryIntegrity},
		"its evidence is of the nonce":     {func(f *fixture, _ *CoordinationRequest) { f.transport.quoteBareNonce = true }, itsAnswer, shared_errors.CategoryIntegrity},
		"it does not take the token":       {func(f *fixture, _ *CoordinationRequest) { f.transport.tokenErr = unreachable }, itsAnswer, shared_errors.CategoryOperational},
		"it does not take the refusal": {func(f *fixture, req *CoordinationRequest) {
			f.transport.assembling, f.transport.refusalErr = refusedKey, unreachable
			*req = refusing(f, sealedLate())
		}, itsAnswer, shared_errors.CategoryOperational},
		"nothing is released to it": {func(f *fixture, _ *CoordinationRequest) { f.coord.policy = denyAll }, itsTEESaid, shared_errors.CategoryAuthority},
		"no share is released to it": {func(f *fixture, req *CoordinationRequest) {
			f.coord.policy, f.transport.assembling = denyAll, refusedKey
			*req = refusing(f, sealedLate())
		}, itsTEESaid, shared_errors.CategoryAuthority},
		"the share cannot be read": {func(f *fixture, req *CoordinationRequest) {
			f.transport.assembling = refusedKey
			req.KeysToRelease, req.OpenFor = nil, openFor(stdtime.Minute)
			req.Share = func(Named) ([]KeyMaterial, error) {
				return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted, "the share's store does not answer", nil)
			}
		}, itsOwn, shared_errors.CategoryAuthority},
		"the share is refused": {func(f *fixture, req *CoordinationRequest) {
			f.transport.assembling = refusedKey
			*req = refusing(f, sealedLate())
		}, itsOwn, shared_errors.CategoryUnknown},
		"the nonce cannot be made": {func(f *fixture, _ *CoordinationRequest) { f.coord.nonceSource = failingNonceSource }, itsOwn, shared_errors.CategoryOperational},
		"the handshake is not recorded": {func(f *fixture, _ *CoordinationRequest) {
			f.auditChain.failKind = audit_event.KindCrossCloudHandshakeInitiated
		}, itsOwn, shared_errors.CategoryUnknown},
		"the attestation is not recorded": {func(f *fixture, _ *CoordinationRequest) {
			f.auditChain.failKind = audit_event.KindCrossCloudAttestationVerified
		}, itsOwn, shared_errors.CategoryUnknown},
		"the release is not recorded":   {func(f *fixture, _ *CoordinationRequest) { f.auditChain.failKind = audit_event.KindKeyReleaseAuthorized }, itsOwn, shared_errors.CategoryUnknown},
		"the request names no endpoint": {func(_ *fixture, req *CoordinationRequest) { req.DestinationEndpoint = "" }, itsOwn, shared_errors.CategoryStructural},
	} {
		f := makeFixture(t)
		req := validRequest(f)
		tc.does(f, &req)
		_, err := f.coord.CoordinateRestore(context.Background(), req)
		require.Error(t, err, name)
		require.Equal(t, tc.want, doingOf(err), "%s: %v", name, err)
		if tc.of != shared_errors.CategoryUnknown {
			require.True(t, shared_errors.Is(err, tc.of), "%s: %v", name, err)
		}
		var of *DestinationError
		if errors.As(err, &of) {
			require.Equal(t, of.Err.Error(), of.Error(), name)
			require.Equal(t, shared_errors.CodeOf(of.Err), shared_errors.CodeOf(err), name)
		}
	}
}

// So does an error of a confirmation: a receipt that does not verify, or
// is another machine's, is what came in the destination's name; one that
// verified and is not of what was released is its TEE's word, and so is a
// signed failure. What this authority's own record says of the receipt is
// its own — a restore of an earlier move, which it waits out, above all:
// the destination is not to be left for that.
func TestConfirmRestore_WhoseDoingItsErrorIs(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	impostor, err := tee.NewSimulated([]byte("impostor"), make([]byte, 32))
	require.NoError(t, err)
	earlier := own(f, rel, 2)
	earlier.TokenID = "tok-earlier"
	fails := func(p tee.Producer) error {
		s, err := receipt.SignFailure(receipt.Failure{Schema: receipt.FailureSchema, KeyID: string(d.keyID), DestinationKind: string(tee.ProviderSimulated),
			DestinationMeasurement: hex.EncodeToString(p.Measurement()), Reason: "the bundle did not open", FailedAt: stdtime.Date(2026, 11, 25, 10, 0, 0, 0, stdtime.UTC)}, p)
		require.NoError(t, err)
		return shared_errors.Operational(shared_errors.CodeResourceExhausted, "the destination says its restore failed",
			&RestoreFailed{Signed: s, Said: shared_errors.Integrity(receipt.CodeRestoreFailed, "restore failed", nil)})
	}
	good := func() receipt.Receipt { return receiptOfShares(rel, d, another(1), own(f, rel, 2)) }
	for name, tc := range map[string]struct {
		signed receipt.Signed
		fetch  error
		does   func(req *ConfirmRequest)
		want   string
	}{
		"it does not answer":               {fetch: shared_errors.Operational(shared_errors.CodeResourceExhausted, "connection refused", nil), want: itsAnswer},
		"it says that it failed":           {fetch: shared_errors.Operational(shared_errors.CodeResourceExhausted, "said", shared_errors.Integrity(receipt.CodeRestoreFailed, "restore failed", nil)), want: itsAnswer},
		"another TEE says that it failed":  {fetch: fails(impostor), want: itsAnswer},
		"its TEE says that it failed":      {fetch: fails(f.destProducer), want: itsTEESaid},
		"the receipt is of another TEE":    {signed: sign(t, good(), impostor), want: itsAnswer},
		"the receipt is none":              {signed: receipt.Signed{Receipt: []byte("{}"), Evidence: []byte("{}")}, want: itsAnswer},
		"the receipt is of another key":    {signed: sign(t, func() receipt.Receipt { r := good(); r.KeyID = "genome-aaaaaaaaaaaa-g3-cccccccccccc"; return r }(), f.destProducer), want: itsTEESaid},
		"the gate's verdict is too little": {signed: sign(t, good(), f.destProducer), does: func(req *ConfirmRequest) { req.RequireGate = receipt.GateExact }, want: itsTEESaid},
		"the share came by a release this authority disowns": {signed: sign(t, receiptOfShares(rel, d, another(1), earlier), f.destProducer),
			does: func(req *ConfirmRequest) {
				req.Own = func(receipt.Release) (AuthorizedRelease, error) {
					return AuthorizedRelease{}, errors.New("not on its record")
				}
			}, want: itsTEESaid},
		"the restore is of an earlier move": {signed: sign(t, receiptOfShares(rel, d, another(1), earlier), f.destProducer),
			does: func(req *ConfirmRequest) {
				req.Own = func(receipt.Release) (AuthorizedRelease, error) {
					return AuthorizedRelease{}, shared_errors.Operational(shared_errors.CodeResourceExhausted, "waited out until its decisions end", nil)
				}
			}, want: itsOwn},
		"the restore names no release of this authority's": {signed: sign(t, receiptOfShares(rel, d, another(1), another(3)), f.destProducer), want: itsOwn},
		"the request names no endpoint":                    {does: func(req *ConfirmRequest) { req.DestinationEndpoint = "" }, want: itsOwn},
	} {
		c := *f.coord
		c.receipts = &fakeReceipts{signed: tc.signed, err: tc.fetch}
		req := ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID}
		if tc.does != nil {
			tc.does(&req)
		}
		_, err := c.ConfirmRestore(context.Background(), req)
		require.Error(t, err, name)
		require.Equal(t, tc.want, doingOf(err), "%s: %v", name, err)
	}

	c := *f.coord
	c.receipts = &fakeReceipts{signed: sign(t, good(), f.destProducer)}
	f.auditChain.failKind = audit_event.KindCrossCloudRestoreCompleted
	_, err = c.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID})
	require.ErrorContains(t, err, "emit failed")
	require.Equal(t, itsOwn, doingOf(err), "the log that does not take the record is this authority's")
}

// A destination's answer in place of a receipt says that it has the key
// whole, or had it, by the code it carries, however deep: it is restoring
// the genome, or its restore failed. Nothing else says so.
func TestHasKey(t *testing.T) {
	t.Parallel()
	said := func(code string) error { return shared_errors.Operational(code, "said", nil) }
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"it restores the key now":       {said(receipt.CodeRestoreInProgress), true},
		"its restore failed":            {shared_errors.Operational(shared_errors.CodeResourceExhausted, "answered no receipt", said(receipt.CodeRestoreFailed)), true},
		"its restore failed, signed":    {fmt.Errorf("asked: %w", &RestoreFailed{Said: said("another")}), true},
		"marked as its answer":          {onItsAnswer(shared_errors.Operational(shared_errors.CodeResourceExhausted, "answered", said(receipt.CodeRestoreInProgress))), true},
		"no release of the key is here": {said(receipt.CodeKeyNotReleased), false},
		"it does not answer":            {errors.New("connection refused"), false},
		"no error":                      {nil, false},
	} {
		require.Equal(t, tc.want, HasKey(tc.err), name)
	}
}

// What a destination says in an answer that nobody signed goes with the
// error into this authority's log and onto its records: it is one line, of
// no more bytes than a receipt or a signed failure may carry of a reason,
// cut between two characters, whatever was said.
func TestClassifyHTTPError_HowMuchOfAnAnswerItCarries(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("щ\n\t", 1<<20)
	body, err := json.Marshal(map[string]any{"error": map[string]string{"category": "integrity", "code": long, "message": long}})
	require.NoError(t, err)
	err = classifyHTTPError(http.StatusUnprocessableEntity, body, "https://x")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%.200v", err)
	require.LessOrEqual(t, len(shared_errors.CodeOf(err)), receipt.MaxRefusedReason)
	require.LessOrEqual(t, len(err.Error()), 3*receipt.MaxRefusedReason+receipt.MaxFailureReason+200)
	require.True(t, utf8.ValidString(err.Error()))
	require.NotContains(t, err.Error(), "\n")

	// A category it does not know is bounded as well.
	body, err = json.Marshal(map[string]any{"error": map[string]string{"category": long, "code": "c", "message": "m"}})
	require.NoError(t, err)
	err = classifyHTTPError(http.StatusConflict, body, "https://x")
	require.Error(t, err)
	require.LessOrEqual(t, len(err.Error()), receipt.MaxRefusedReason+receipt.MaxFailureReason+400)
}
