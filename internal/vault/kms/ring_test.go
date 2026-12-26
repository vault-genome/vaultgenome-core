// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// inTurn is a turn of the ring of the operator's policy serial 7.
func inTurn(n uint64) *krt.Ring {
	return &krt.Ring{PolicySerial: 7, PolicySHA256: bytes.Repeat([]byte{0xab}, sha256.Size), Turn: n}
}

// ofTurn is how a destination's receipt names that turn.
func ofTurn(n uint64) *receipt.Ring {
	return &receipt.Ring{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", sha256.Size), Turn: n}
}

// releasedShareIn is releasedShare for a custodian that releases in that
// turn of its policy's ring; nil for a policy that names no fleet.
func releasedShareIn(t *testing.T, f *fixture, d dealt, index int, ring *krt.Ring) AuthorizedRelease {
	t.Helper()
	req := shareRequest(f, d.material(index))
	req.Ring = ring
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	rel, err := FindAuthorizedRelease(auditEvents(f), req.DecisionID)
	require.NoError(t, err)
	return rel
}

// receiptOfTurn is receiptOfShares as a destination signs it for shares
// released in that turn.
func receiptOfTurn(rel AuthorizedRelease, d dealt, ring *receipt.Ring, releases ...receipt.Release) receipt.Receipt {
	r := receiptOfShares(rel, d, releases...)
	r.Custody.Ring = ring
	r.Schema = receipt.SchemaOf(r.Custody)
	return r
}

// Under a policy that names a fleet a custodian releases its share in a
// turn of the ring (ADR 0044, decision 2): the token names the turn under
// the custodian's signature, and the record of the release keeps it. A
// release under a policy that names no fleet is of the schema it was, and
// names none.
func TestCoordinateRestore_AShareIsReleasedInATurn(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	for _, n := range []uint64{0, 2} {
		f := makeFixture(t)
		req := shareRequest(f, d.material(2))
		req.Ring = inTurn(n)
		_, err := f.coord.CoordinateRestore(context.Background(), req)
		require.NoError(t, err)

		require.Len(t, f.transport.sentTokens, 1)
		tok := f.transport.sentTokens[0]
		require.NoError(t, tok.Validate())
		require.NoError(t, tok.VerifySignature(f.keyStore))
		require.Equal(t, krt.SchemaVersionRing, tok.SchemaVersion)
		require.Equal(t, inTurn(n), tok.Ring)
		require.Equal(t, krt.PurposeSealingShare, tok.Wrapped[0].Purpose)
		// The token's turn is its own: what the caller does with the
		// request afterwards changes nothing that was signed.
		req.Ring.PolicySHA256[0] ^= 0xff
		req.Ring.Turn++
		require.Equal(t, inTurn(n), tok.Ring)
		require.NoError(t, tok.VerifySignature(f.keyStore))

		require.Equal(t, audit_event.KindKeyReleaseAuthorized, f.auditChain.events[2].Kind)
		var recorded struct {
			Ring *krt.Ring `json:"ring"`
		}
		require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &recorded))
		require.Equal(t, inTurn(n), recorded.Ring)
		rel, err := FindAuthorizedRelease(auditEvents(f), req.DecisionID)
		require.NoError(t, err)
		require.Equal(t, inTurn(n), rel.Ring)
	}

	// The share the destination names is released in a turn the same way.
	f := makeFixture(t)
	f.transport.assembling = d.keyID
	req := validRequest(f)
	req.KeysToRelease, req.OpenFor, req.Ring = nil, openFor(10*time.Minute), inTurn(1)
	req.Share = func(Named) ([]KeyMaterial, error) { return []KeyMaterial{d.material(2)}, nil }
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, krt.SchemaVersionRing, f.transport.sentTokens[0].SchemaVersion)
	require.Equal(t, inTurn(1), f.transport.sentTokens[0].Ring)

	// Under a policy that names no fleet: schema 3, and no turn on the
	// token or on the record.
	f = makeFixture(t)
	rel := releasedShareIn(t, f, d, 2, nil)
	require.Nil(t, rel.Ring)
	require.Equal(t, krt.SchemaVersionShares, f.transport.sentTokens[0].SchemaVersion)
	require.Nil(t, f.transport.sentTokens[0].Ring)
	require.NotContains(t, string(f.auditChain.events[2].Payload), `"ring"`)
}

// A turn goes with a release of shares, and names its policy in full:
// anything else is refused before a handshake is sent.
func TestCoordinateRestore_RefusesATurnThatIsNotAReleasesToName(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	named := func(req *CoordinationRequest) {
		req.KeysToRelease = nil
		req.Share = func(Named) ([]KeyMaterial, error) { return []KeyMaterial{d.material(2)}, nil }
	}
	for name, tc := range map[string]struct {
		edit func(req *CoordinationRequest)
		code string
		want string
	}{
		"a release of keys in a turn": {func(req *CoordinationRequest) { req.KeysToRelease, req.OpenFor = validKeyMaterial(), nil }, shared_errors.CodeCrossFieldInconsistent, "a turn of a ring is a custodian's, with a release of shares"},
		"a policy of no serial":       {func(req *CoordinationRequest) { req.Ring.PolicySerial = 0 }, shared_errors.CodeFieldValueInvalid, "Ring names the policy its turn is under by a serial from 1 and the 32 bytes of its digest"},
		"a policy of no digest":       {func(req *CoordinationRequest) { req.Ring.PolicySHA256 = nil }, shared_errors.CodeFieldValueInvalid, "Ring names the policy its turn is under by a serial from 1 and the 32 bytes of its digest"},
		"a digest of 31 bytes":        {func(req *CoordinationRequest) { req.Ring.PolicySHA256 = req.Ring.PolicySHA256[:31] }, shared_errors.CodeFieldValueInvalid, "Ring names the policy its turn is under by a serial from 1 and the 32 bytes of its digest"},
		"no serial, the share named by the destination": {func(req *CoordinationRequest) {
			named(req)
			req.Ring.PolicySerial = 0
		}, shared_errors.CodeFieldValueInvalid, "Ring names the policy its turn is under by a serial from 1 and the 32 bytes of its digest"},
	} {
		f := makeFixture(t)
		req := shareRequest(f, d.material(2))
		req.Ring = inTurn(2)
		tc.edit(&req)
		_, err := f.coord.CoordinateRestore(context.Background(), req)
		require.Error(t, err, name)
		require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err), "%s: %v", name, err)
		require.Equal(t, tc.code, shared_errors.CodeOf(err), "%s: %v", name, err)
		require.ErrorContains(t, err, tc.want, name)
		require.Empty(t, f.auditChain.events, "%s: nothing on the record", name)
		require.Empty(t, f.transport.sentHandshakes, "%s: no handshake", name)
	}
}

// A custodian confirms a restore by a receipt that names the turn it
// released in (ADR 0044, decision 2): the same policy, by serial and
// digest, and the same turn — or none, for a release in none. A receipt
// of another turn is no word on this custodian's decision, whether its
// share gave the key or was not needed.
func TestConfirmRestore_HoldsTheReceiptToTheTurnOfTheRelease(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	confirm := func(f *fixture, rel AuthorizedRelease, r receipt.Receipt) (ConfirmResult, error) {
		f.coord.receipts = &fakeReceipts{signed: sign(t, r, f.destProducer)}
		return f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: expected()})
	}

	// The turn of the release: confirmed, and on the record with the rest.
	for _, n := range []uint64{0, 2} {
		f := makeFixture(t)
		rel := releasedShareIn(t, f, d, 2, inTurn(n))
		res, err := confirm(f, rel, receiptOfTurn(rel, d, ofTurn(n), another(1), own(f, rel, 2)))
		require.NoError(t, err)
		require.True(t, *res.ShareUsed)
		last := f.auditChain.events[len(f.auditChain.events)-1]
		require.Equal(t, audit_event.KindCrossCloudRestoreCompleted, last.Kind)
		var p restoreConfirmedPayload
		require.NoError(t, json.Unmarshal(last.Payload, &p))
		require.Equal(t, ofTurn(n), p.Custody.Ring)
	}

	other := ofTurn(2)
	other.PolicySerial = 8
	digest := ofTurn(2)
	digest.PolicySHA256 = strings.Repeat("cd", sha256.Size)
	for name, tc := range map[string]struct {
		released *krt.Ring
		signed   *receipt.Ring
		want     string
	}{
		"a receipt of no turn":            {inTurn(2), nil, "the receipt says its key's shares were released in no turn of a ring; the recorded release was made in turn 2 under policy serial 7 (abababababab…)"},
		"a receipt of the turn before":    {inTurn(2), ofTurn(1), "the receipt says its key's shares were released in turn 1 under policy serial 7 (abababababab…); the recorded release was made in turn 2 under policy serial 7 (abababababab…)"},
		"a receipt of a turn after":       {inTurn(2), ofTurn(3), "released in turn 3 under policy serial 7"},
		"a receipt of another policy":     {inTurn(2), other, "released in turn 2 under policy serial 8 (abababababab…); the recorded release was made in turn 2 under policy serial 7"},
		"a receipt of another digest":     {inTurn(2), digest, "released in turn 2 under policy serial 7 (cdcdcdcdcdcd…); the recorded release was made in turn 2 under policy serial 7 (abababababab…)"},
		"a turn for a release in no turn": {nil, ofTurn(0), "the receipt says its key's shares were released in turn 0 under policy serial 7 (abababababab…); the recorded release was made in no turn of a ring"},
	} {
		// The share gave the key.
		f := makeFixture(t)
		rel := releasedShareIn(t, f, d, 2, tc.released)
		before := len(f.auditChain.events)
		_, err := confirm(f, rel, receiptOfTurn(rel, d, tc.signed, another(1), own(f, rel, 2)))
		require.ErrorContains(t, err, tc.want, name)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err), name)
		require.Len(t, f.auditChain.events, before, "%s: nothing on the record", name)

		// The share was not needed, and the receipt names it as late: the
		// turn is held all the same, and before anything else is said.
		late := receiptOfTurn(rel, d, tc.signed, another(1), another(3))
		late.Custody.Late = []receipt.Release{own(f, rel, 2)}
		_, err = confirm(f, rel, late)
		require.ErrorContains(t, err, tc.want, "%s, the share not needed", name)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err), name)
		require.Len(t, f.auditChain.events, before, "%s, the share not needed: nothing on the record", name)
	}

	// An earlier release of the same share that the receipt names, and the
	// custodian answers for, is held to the receipt's turn as well: a share
	// released in the turn before gave no key of this turn.
	f := makeFixture(t)
	first := releasedShareIn(t, f, d, 2, inTurn(1))
	latest := releasedShareIn(t, f, d, 2, inTurn(2))
	require.NotEqual(t, first.TokenID, latest.TokenID)
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfTurn(latest, d, ofTurn(2), another(1), own(f, first, 2)), f.destProducer)}
	before := len(f.auditChain.events)
	_, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: latest, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: expected(),
		Own: func(receipt.Release) (AuthorizedRelease, error) { return first, nil }})
	require.ErrorContains(t, err, "the receipt says its key's shares were released in turn 2 under policy serial 7 (abababababab…); the release it names (token ")
	require.ErrorContains(t, err, ") was made in turn 1 under policy serial 7 (abababababab…)")
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	require.Len(t, f.auditChain.events, before)
}
