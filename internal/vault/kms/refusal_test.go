// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// refusing is a custodian's request whose Share finds the generation the
// destination names wanting: its word on it.
func refusing(f *fixture, found *NotVouched) CoordinationRequest {
	req := validRequest(f)
	req.KeysToRelease = nil
	req.Share = func(Named) ([]KeyMaterial, error) { return nil, found }
	req.OpenFor = openFor(10 * time.Minute)
	return req
}

const refusedKey = ids.KeyID("genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")

func sealedLate() *NotVouched {
	return &NotVouched{KeyID: refusedKey, Index: 2, Why: errors.New("generation 3 was sealed at 2026-05-09T11:59:58Z, after the cutoff 2026-05-09T11:59:30Z")}
}

// A custodian that held the generation the destination is assembling to
// its checks and found it wanting tells the destination so (ADR 0042,
// decision 6): a refusal under its signing key, given in the handshake it
// has just made — it names the request and the key the destination made
// for it — with the generation, the custodian's index, the reason and how
// long its decision stays open. It is on the custodian's record before it
// is sent, and no share goes with it.
func TestCoordinateRestore_ACustodiansFindingIsToldTheDestination(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.assembling = refusedKey
	f.transport.onRefusal = func() {
		require.Len(t, f.auditChain.events, 3, "the refusal is on the record before it is sent")
		require.Equal(t, audit_event.KindKeyReleaseDenied, f.auditChain.events[2].Kind)
	}
	req := refusing(f, sealedLate())
	req.OpenFor = openFor(10*time.Minute + 900*time.Microsecond)
	res, err := f.coord.CoordinateRestore(context.Background(), req)

	// The caller is answered with the custodian's own word, as before.
	var found *NotVouched
	require.ErrorAs(t, err, &found)
	require.Equal(t, refusedKey, found.KeyID)
	require.ErrorContains(t, err, "after the cutoff")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), "%v", err)
	require.Empty(t, f.transport.sentTokens, "no share goes with a refusal")

	require.Len(t, f.transport.sentRefusals, 1)
	got := f.transport.sentRefusals[0]
	keyHash := sha256.Sum256(f.transport.recipientPub)
	require.Equal(t, rr.SchemaVersionCurrent, got.SchemaVersion)
	require.NotEmpty(t, res.RefusalID)
	require.Equal(t, res.RefusalID, got.RefusalID)
	require.Equal(t, req.DecisionID, got.DecisionID)
	require.Equal(t, res.HandshakeRequestID, got.RequestID)
	require.Equal(t, keyHash[:], got.RecipientKeySHA256, "the key the destination made for this handshake")
	require.Equal(t, []byte(f.destMeasure), got.DestinationMeasurement)
	require.Equal(t, refusedKey, got.KeyID)
	require.EqualValues(t, 2, got.Index)
	require.Equal(t, "generation 3 was sealed at 2026-05-09T11:59:58Z, after the cutoff 2026-05-09T11:59:30Z", got.Reason)
	require.EqualValues(t, 600_000, got.DecisionOpenMillis, "counted down to the whole millisecond")
	require.Equal(t, f.sourceKID, got.SigningKeyID)
	require.NoError(t, got.Validate())
	require.NoError(t, got.VerifySignature(f.keyStore))
	touched := got
	touched.KeyID = "genome-aaaaaaaaaaaa-g2-bbbbbbbbbbbb"
	require.Error(t, touched.VerifySignature(f.keyStore), "the generation is under the signature")

	// The record: a denial at the custody stage that names the refusal.
	var denied keyReleaseDeniedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &denied))
	require.Equal(t, denialCustody, denied.Stage)
	require.Equal(t, got.RefusalID, denied.RefusalID)
	require.Equal(t, refusedKey, denied.KeyID)
	require.Equal(t, got.Reason, denied.RefusalReason)
	require.Equal(t, keyHash[:], denied.RecipientKeySHA256)
	require.EqualValues(t, 600_000, denied.DecisionOpenMillis)
	require.Equal(t, got.RefusedAt, denied.DeniedAt)
	require.Equal(t, ids.AuditEventID("audit-3"), got.AuditEventID, "the refusal points at its record")
	require.Contains(t, denied.Reason, "no share of key")

	// And read back from the log.
	recorded, err := RecordedRefusals(auditEvents(f))
	require.NoError(t, err)
	require.Equal(t, []RecordedRefusal{{
		RefusalID: got.RefusalID, DecisionID: req.DecisionID, RequestID: got.RequestID, KeyID: refusedKey,
		DestinationKind: f.destKind, DestinationMeasurement: []byte(f.destMeasure), Reason: got.Reason, RefusedAt: got.RefusedAt, AuditID: "audit-3",
	}}, recorded)
}

// A reason is fitted to what a refusal and a receipt carry: one line,
// bounded, cut between two characters.
func TestCoordinateRestore_ARefusalsReasonIsOneBoundedLine(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.assembling = refusedKey
	long := &NotVouched{KeyID: refusedKey, Index: 2, Why: errors.New("the word beside share 3\n\tis not custodian 3's — " + strings.Repeat("and so on ", 40))}
	_, err := f.coord.CoordinateRestore(context.Background(), refusing(f, long))
	require.ErrorAs(t, err, new(*NotVouched))
	got := f.transport.sentRefusals[0]
	require.NoError(t, got.Validate())
	require.LessOrEqual(t, len(got.Reason), rr.MaxReason)
	require.True(t, strings.HasPrefix(got.Reason, "the word beside share 3 is not custodian 3's — and so on and so on"), got.Reason)
	require.Equal(t, receipt.Reason(long.Why.Error()), got.Reason, "as a receipt that names the refusal will carry it")
	require.NoError(t, got.VerifySignature(f.keyStore))
}

// Where a custodian keeps its files is for its own record: the refusal that it
// signs, and that a receipt carries, names one by its name alone.
func TestCoordinateRestore_ARefusalSaysNothingOfWhereACustodianKeepsItsFiles(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.assembling = refusedKey
	kept := &fs.PathError{Op: "open", Path: "/var/lib/vault/vcek/ab12.der", Err: syscall.EACCES}
	found := &NotVouched{KeyID: refusedKey, Index: 2, Why: fmt.Errorf("its report does not verify: %w", kept)}
	_, err := f.coord.CoordinateRestore(context.Background(), refusing(f, found))
	require.ErrorContains(t, err, "its report does not verify: open /var/lib/vault/vcek/ab12.der: permission denied")
	require.Equal(t, "its report does not verify: open ab12.der: permission denied", f.transport.sentRefusals[0].Reason)
	var denied keyReleaseDeniedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &denied))
	require.Equal(t, f.transport.sentRefusals[0].Reason, denied.RefusalReason, "as it was sent")
	require.Contains(t, denied.Reason, "/var/lib/vault/vcek/ab12.der")
}

// What is not told the destination, and what the custodian is answered
// then.
func TestCoordinateRestore_WhenNoRefusalIsGiven(t *testing.T) {
	t.Parallel()

	// The destination did not take it: the custodian's word is on its
	// record, the destination counts nothing, and the custodian is told to
	// come again — not that it has refused.
	f := makeFixture(t)
	f.transport.assembling = refusedKey
	f.transport.refusalErr = shared_errors.Integrity(shared_errors.CodeAttestationDenied, "the destination: no outstanding handshake", nil)
	res, err := f.coord.CoordinateRestore(context.Background(), refusing(f, sealedLate()))
	require.ErrorContains(t, err, "is on this authority's record and the destination did not take it")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.NotErrorAs(t, err, new(*NotVouched))
	require.Empty(t, res.RefusalID)
	recorded, rerr := RecordedRefusals(auditEvents(f))
	require.NoError(t, rerr)
	require.Len(t, recorded, 1)

	// A decision that has run out: nothing is refused under it, as nothing
	// is released under it.
	for name, left := range map[string]time.Duration{"less than a millisecond": 999 * time.Microsecond, "nothing": 0, "less than nothing": -time.Minute} {
		f := makeFixture(t)
		f.transport.assembling = refusedKey
		req := refusing(f, sealedLate())
		req.OpenFor = openFor(left)
		_, err := f.coord.CoordinateRestore(context.Background(), req)
		require.ErrorContains(t, err, "is neither released nor refused under it", name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%s: %v", name, err)
		require.Empty(t, f.transport.sentRefusals, name)
		require.Len(t, f.auditChain.events, 3, name)
		var denied keyReleaseDeniedPayload
		require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &denied))
		require.Empty(t, denied.RefusalID, name)
		recorded, err := RecordedRefusals(auditEvents(f))
		require.NoError(t, err)
		require.Empty(t, recorded, "%s: a denial with nothing said to the destination is no refusal", name)
	}

	// More than a refusal may say.
	f = makeFixture(t)
	f.transport.assembling = refusedKey
	req := refusing(f, sealedLate())
	req.OpenFor = openFor(25 * time.Hour)
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a refusal says at most 86400000")
	require.Empty(t, f.transport.sentRefusals)

	// A word that is not of the key named, or not a custodian's.
	for name, found := range map[string]*NotVouched{
		"of another key":                  {KeyID: "genome-aaaaaaaaaaaa-g2-bbbbbbbbbbbb", Index: 2, Why: errors.New("sealed late")},
		"under index 0":                   {KeyID: refusedKey, Index: 0, Why: errors.New("sealed late")},
		"under index 256":                 {KeyID: refusedKey, Index: 256, Why: errors.New("sealed late")},
		"with no reason":                  {KeyID: refusedKey, Index: 2},
		"with a reason that says nothing": {KeyID: refusedKey, Index: 2, Why: errors.New(" \n\t")},
	} {
		f := makeFixture(t)
		f.transport.assembling = refusedKey
		_, err := f.coord.CoordinateRestore(context.Background(), refusing(f, found))
		require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), "%s: %v", name, err)
		require.ErrorContains(t, err, "a refusal is of the key named", name)
		require.Empty(t, f.transport.sentRefusals, name)
	}

	// The first custodian's is, and that of the last one that a set may have.
	for _, index := range []uint32{1, 255} {
		f := makeFixture(t)
		f.transport.assembling = refusedKey
		_, err := f.coord.CoordinateRestore(context.Background(), refusing(f, &NotVouched{KeyID: refusedKey, Index: index, Why: errors.New("sealed late")}))
		require.ErrorAs(t, err, new(*NotVouched))
		require.Len(t, f.transport.sentRefusals, 1)
		require.Equal(t, index, f.transport.sentRefusals[0].Index)
	}

	// A refusal that cannot be recorded is not sent.
	f = makeFixture(t)
	f.transport.assembling = refusedKey
	f.auditChain.failKind = audit_event.KindKeyReleaseDenied
	_, err = f.coord.CoordinateRestore(context.Background(), refusing(f, sealedLate()))
	require.ErrorContains(t, err, "recording the refusal failed, and it was not sent")
	require.ErrorAs(t, err, new(*NotVouched), "the custodian's word stands")
	require.Empty(t, f.transport.sentRefusals)

	// An ID for it that cannot be made.
	f = makeFixtureWith(t, nil, func(c *Config) { c.IDGenerator = &failingDecisionIDs{} })
	f.transport.assembling = refusedKey
	_, err = f.coord.CoordinateRestore(context.Background(), refusing(f, sealedLate()))
	require.ErrorContains(t, err, "refusal id generation failed")
	require.Empty(t, f.transport.sentRefusals)

	// A signer that went away between the handshake and the refusal.
	f = makeFixture(t)
	f.transport.assembling = refusedKey
	f.coord.keySigner = &countingSigner{Signer: f.keyStore, failAt: 2}
	_, err = f.coord.CoordinateRestore(context.Background(), refusing(f, sealedLate()))
	require.ErrorContains(t, err, "signer offline")
	require.Empty(t, f.transport.sentRefusals)
}

// failingDecisionIDs makes request IDs and no decision ID.
type failingDecisionIDs struct{ fakeIDGen }

func (*failingDecisionIDs) NewDecisionID() (ids.DecisionID, error) {
	return "", errors.New("no IDs left (test injection)")
}

// RecordedRefusals refuses a log whose denials do not decode.
func TestRecordedRefusals_ALogThatDoesNotDecode(t *testing.T) {
	t.Parallel()
	_, err := RecordedRefusals([]audit_event.AuditEvent{{EventID: "audit-1", Kind: audit_event.KindKeyReleaseDenied, Payload: []byte(`{"decision_id":`)}})
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%v", err)
	require.ErrorContains(t, err, "audit event audit-1 does not decode")
	none, err := RecordedRefusals(nil)
	require.NoError(t, err)
	require.Empty(t, none)
}

// The word a custodian gives reads as what it is.
func TestNotVouched(t *testing.T) {
	t.Parallel()
	why := errors.New("sealed late")
	nv := &NotVouched{KeyID: refusedKey, Index: 2, Why: why}
	require.Equal(t, "custodian does not vouch for key genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb: sealed late", nv.Error())
	require.ErrorIs(t, nv, why)
}
