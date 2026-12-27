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
	"net/http/httptest"
	"strings"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// fakeReceipts serves one signed receipt, as a destination would.
type fakeReceipts struct {
	signed receipt.Signed
	err    error
	asked  []ids.KeyID
}

func (f *fakeReceipts) FetchRestoreReceipt(_ context.Context, _ string, kid ids.KeyID) (receipt.Signed, error) {
	f.asked = append(f.asked, kid)
	return f.signed, f.err
}

// released runs a real release through the fixture and returns what the
// audit log recorded for it.
func released(t *testing.T, f *fixture) AuthorizedRelease {
	t.Helper()
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	rel, err := FindAuthorizedRelease(auditEvents(f), validRequest(f).DecisionID)
	require.NoError(t, err)
	return rel
}

func auditEvents(f *fixture) []audit_event.AuditEvent {
	out := make([]audit_event.AuditEvent, 0, len(f.auditChain.events))
	for i, e := range f.auditChain.events {
		out = append(out, audit_event.AuditEvent{EventID: ids.AuditEventID(fmt.Sprintf("audit-%d", i+1)), Kind: e.Kind, Payload: e.Payload, RequestID: e.RequestID})
	}
	return out
}

// receiptFor is the receipt an honest destination signs after restoring
// the genome keyed kid under rel.
func receiptFor(rel AuthorizedRelease, kid ids.KeyID) receipt.Receipt {
	at := stdtime.Date(2026, 9, 15, 3, 0, 0, 0, stdtime.UTC)
	return receipt.Receipt{
		Schema:                 receipt.Schema,
		KeyID:                  string(kid),
		DecisionID:             string(rel.DecisionID),
		RequestID:              string(rel.RequestID),
		TokenID:                string(rel.TokenID),
		DestinationKind:        string(rel.DestinationKind),
		DestinationMeasurement: hex.EncodeToString(rel.DestinationMeasurement),
		BundleSHA256:           strings.Repeat("ab", 32),
		Generation:             1,
		ContentKind:            "dir",
		PayloadSHA256:          "sha256:" + strings.Repeat("cd", 32),
		TreeSHA256:             strings.Repeat("ef", 32),
		Files:                  3,
		Bytes:                  4096,
		KeyReceivedAt:          at,
		RestoredAt:             at.Add(stdtime.Second),
		RestoreSeconds:         0.8,
	}
}

func sign(t *testing.T, r receipt.Receipt, p tee.Producer) receipt.Signed {
	t.Helper()
	s, err := receipt.Sign(r, p)
	require.NoError(t, err)
	return s
}

func expected() *ExpectedGenome {
	return &ExpectedGenome{
		BundleSHA256:  strings.Repeat("ab", 32),
		PayloadSHA256: "sha256:" + strings.Repeat("cd", 32),
		TreeSHA256:    strings.Repeat("ef", 32),
	}
}

// The destination's word, signed by the TEE the key went to and naming
// the same release, is recorded as the restore's completion.
func TestConfirmRestore_RecordsAVerifiedReceipt(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	require.Equal(t, []ids.KeyID{"dek-1", "dek-2"}, rel.KeyIDs)
	fetch := &fakeReceipts{signed: sign(t, receiptFor(rel, "dek-1"), f.destProducer)}
	f.coord.receipts = fetch

	res, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{
		Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1", Expect: expected(),
	})
	require.NoError(t, err)
	require.True(t, res.MatchedOperatorBundle)
	require.Equal(t, []ids.KeyID{"dek-1"}, fetch.asked)

	last := f.auditChain.events[len(f.auditChain.events)-1]
	require.Equal(t, audit_event.KindCrossCloudRestoreCompleted, last.Kind)
	require.Equal(t, rel.RequestID, last.RequestID)
	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(last.Payload, &p))
	require.Equal(t, rel.DecisionID, p.DecisionID)
	require.Equal(t, rel.TokenID, p.TokenID)
	require.Equal(t, ids.KeyID("dek-1"), p.KeyID)
	require.Equal(t, strings.Repeat("ef", 32), p.TreeSHA256)
	require.Equal(t, res.ReceiptSHA256, p.ReceiptSHA256)
	require.Len(t, p.EvidenceSHA256, 32)
	require.True(t, p.MatchedOperatorBundle)
	require.Equal(t, string(rel.AuditID), p.ReleaseAuditID)

	// Without the operator's bundle it still confirms, and says so.
	res, err = f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
	require.NoError(t, err)
	require.False(t, res.MatchedOperatorBundle)
}

// Anything that does not add up is refused, and nothing is recorded.
func TestConfirmRestore_RefusesWhatDoesNotMatchTheRelease(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	impostor, err := tee.NewSimulated([]byte("impostor"), make([]byte, 32))
	require.NoError(t, err)
	eventsBefore := len(f.auditChain.events)

	edit := func(mutate func(r *receipt.Receipt)) receipt.Signed {
		r := receiptFor(rel, "dek-1")
		mutate(&r)
		return sign(t, r, f.destProducer)
	}
	otherRelease := rel
	otherRelease.DestinationMeasurement = make([]byte, 32)

	for name, tc := range map[string]struct {
		req      ConfirmRequest
		signed   receipt.Signed
		fetchErr error
		category shared_errors.Category
		want     string
	}{
		"key not released": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-9"},
			receipt.Signed{}, nil, shared_errors.CategoryAuthority, "was not released"},
		"another TEE signed it": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			sign(t, receiptFor(rel, "dek-1"), impostor), nil, shared_errors.CategoryIntegrity, "receipt refused"},
		"released elsewhere": {ConfirmRequest{Release: otherRelease, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			sign(t, receiptFor(rel, "dek-1"), f.destProducer), nil, shared_errors.CategoryIntegrity, "the key was released to"},
		"other decision": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			edit(func(r *receipt.Receipt) { r.DecisionID = "dec-other" }), nil, shared_errors.CategoryIntegrity, "decision_id"},
		"other token": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			edit(func(r *receipt.Receipt) { r.TokenID = "tok-other" }), nil, shared_errors.CategoryIntegrity, "token_id"},
		"other request": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			edit(func(r *receipt.Receipt) { r.RequestID = "req-other" }), nil, shared_errors.CategoryIntegrity, "request_id"},
		"other key": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			edit(func(r *receipt.Receipt) { r.KeyID = "dek-2" }), nil, shared_errors.CategoryIntegrity, "key_id"},
		"other genome": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1", Expect: expected()},
			edit(func(r *receipt.Receipt) { r.TreeSHA256 = strings.Repeat("00", 32) }), nil, shared_errors.CategoryIntegrity, "tree_sha256"},
		"other bundle": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1", Expect: expected()},
			edit(func(r *receipt.Receipt) { r.BundleSHA256 = strings.Repeat("11", 32) }), nil, shared_errors.CategoryIntegrity, "bundle_sha256"},
		"destination down": {ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			receipt.Signed{}, shared_errors.Operational(shared_errors.CodeResourceExhausted, "restore not complete", nil), shared_errors.CategoryOperational, "restore not complete"},
		"no endpoint": {ConfirmRequest{Release: rel, KeyID: "dek-1"},
			receipt.Signed{}, nil, shared_errors.CategoryStructural, "DestinationEndpoint"},
		"no release": {ConfirmRequest{DestinationEndpoint: "https://dest", KeyID: "dek-1"},
			receipt.Signed{}, nil, shared_errors.CategoryStructural, "incomplete"},
	} {
		t.Run(name, func(t *testing.T) {
			c := *f.coord
			c.receipts = &fakeReceipts{signed: tc.signed, err: tc.fetchErr}
			_, err := c.ConfirmRestore(context.Background(), tc.req)
			require.ErrorContains(t, err, tc.want)
			require.True(t, shared_errors.Is(err, tc.category), "category of %v", err)
		})
	}
	require.Len(t, f.auditChain.events, eventsBefore, "a refused confirmation records nothing")

	_, err = f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
	require.ErrorContains(t, err, "no ReceiptFetcher")
}

func TestConfirmRestore_ReportsAnAuditFailure(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptFor(rel, "dek-1"), f.destProducer)}
	f.auditChain.failKind = audit_event.KindCrossCloudRestoreCompleted
	_, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
	require.ErrorContains(t, err, "emit failed")
}

func TestFindAuthorizedRelease(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	first := released(t, f)
	second := released(t, f) // the same decision released again
	require.NotEqual(t, first.RequestID, second.RequestID)
	require.Equal(t, second.RequestID, func() ids.RequestID {
		r, err := FindAuthorizedRelease(auditEvents(f), validRequest(f).DecisionID)
		require.NoError(t, err)
		return r.RequestID
	}(), "the latest release of a decision")

	_, err := FindAuthorizedRelease(auditEvents(f), "dec-never")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))

	bad := []audit_event.AuditEvent{{EventID: "e1", Kind: audit_event.KindKeyReleaseAuthorized, Payload: []byte("{")}}
	_, err = FindAuthorizedRelease(bad, "dec")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
}

func TestHTTPTransport_FetchRestoreReceipt(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	good := sign(t, receiptFor(AuthorizedRelease{
		DecisionID: "d", RequestID: "r", TokenID: "t", DestinationKind: tee.ProviderSimulated,
		DestinationMeasurement: f.destMeasure,
	}, "genome-x"), f.destProducer)
	failure, err := receipt.SignFailure(receipt.Failure{Schema: receipt.FailureSchema, KeyID: "failed-and-signed", DestinationKind: string(tee.ProviderSimulated),
		DestinationMeasurement: hex.EncodeToString(f.destMeasure), Reason: "restorer: the gate backend could not run: exit status 1", FailedAt: stdtime.Date(2026, 11, 25, 10, 0, 0, 0, stdtime.UTC)}, f.destProducer)
	require.NoError(t, err)
	var gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotKey = r.Header.Get("Authorization"), r.URL.Query().Get("key_id")
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "/v1/genome/receipt", r.URL.Path)
		switch gotKey {
		case "genome-x":
			_ = json.NewEncoder(w).Encode(good)
		case "busy":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":{"category":"operational","code":"restore_in_progress","message":"restore not complete"},"restore":{"state":"gating"}}`))
		case "failed":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"category":"integrity","code":"restore_failed","message":"restore failed: restorer: the gate backend could not run: exit status 1"},"restore":{"state":"failed"}}`))
		case "failed-and-signed":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"category": "integrity", "code": "restore_failed", "message": "restore failed: restorer: the gate backend could not run: exit status 1"}, "failure": failure})
		case "busy-as-earlier-releases-said-it":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"restore not complete"}`))
		case "failed-as-earlier-releases-said-it":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":"restore failed: restorer: the gate backend could not run: exit status 1"}`))
		default:
			_, _ = w.Write([]byte(`{"receipt":""}`))
		}
	}))
	defer srv.Close()
	tr := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client(), BearerToken: "tok-123", RequestTimeout: 5 * stdtime.Second})

	s, err := tr.FetchRestoreReceipt(context.Background(), srv.URL+"/", "genome-x")
	require.NoError(t, err)
	require.Equal(t, good, s)
	require.Equal(t, "Bearer tok-123", gotAuth)

	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "busy")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a restore in progress is retried: %v", err)
	require.Equal(t, receipt.CodeRestoreInProgress, shared_errors.CodeOf(err))

	// A restore that failed, said with nothing the destination's TEE
	// signed, is no word on the restore (finding A8-5): retried, and
	// reported as what the destination said — its own code and reason.
	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "failed")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "an unsigned word ends the run: %v", err)
	require.Contains(t, err.Error(), "integrity[restore_failed]")
	require.Contains(t, err.Error(), "restore failed: restorer: the gate backend could not run")
	require.NotContains(t, err.Error(), shared_errors.CodeSignatureInvalid)
	require.False(t, errors.As(err, new(*RestoreFailed)))
	// Said beside the TEE's word on it, it comes to the caller to verify
	// (ConfirmRestore): until then it is no word either.
	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "failed-and-signed")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	var failed *RestoreFailed
	require.True(t, errors.As(err, &failed))
	require.Equal(t, failure, failed.Signed)
	require.Contains(t, failed.Error(), "integrity[restore_failed]")

	// A destination of an earlier release answers without the envelope:
	// it is classified by its status alone, as before.
	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "busy-as-earlier-releases-said-it")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "failed-as-earlier-releases-said-it")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.Contains(t, err.Error(), "returned HTTP 422")

	_, err = tr.FetchRestoreReceipt(context.Background(), srv.URL, "empty")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "an answer that is no receipt ends the run: %v", err)

	_, err = tr.FetchRestoreReceipt(context.Background(), "http://127.0.0.1:1", "genome-x")
	require.Error(t, err)
	require.False(t, errors.Is(err, context.Canceled))
}

// Whether a restore this authority confirmed is there no more is what the
// destination answers in place of its receipt: another restore's, or that
// it has none — it restores the key now, that failed, or no release of the
// key is here. No answer, one that does not read, and an error of the
// destination's say nothing of the restore.
func TestHTTPTransport_RestoreGone(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rc := receiptFor(AuthorizedRelease{DecisionID: "d", RequestID: "r", TokenID: "t", DestinationKind: tee.ProviderSimulated, DestinationMeasurement: f.destMeasure}, "genome-x")
	signed, err := json.Marshal(sign(t, rc, f.destProducer))
	require.NoError(t, err)
	failure, err := receipt.SignFailure(receipt.Failure{Schema: receipt.FailureSchema, KeyID: "genome-x", DestinationKind: string(tee.ProviderSimulated),
		DestinationMeasurement: hex.EncodeToString(f.destMeasure), Reason: "the bundle did not open", FailedAt: rc.RestoredAt}, f.destProducer)
	require.NoError(t, err)
	failed, err := json.Marshal(map[string]any{"error": map[string]string{"category": "integrity", "code": receipt.CodeRestoreFailed, "message": "restore failed"}, "failure": failure})
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		status  int
		body    string
		done    stdtime.Time
		gone    bool
		unknown bool
	}{
		"its receipt":                       {status: http.StatusOK, body: string(signed), done: rc.RestoredAt},
		"its receipt, in another time zone": {status: http.StatusOK, body: string(signed), done: rc.RestoredAt.In(stdtime.FixedZone("", 3600))},
		"the receipt of a later restore":    {status: http.StatusOK, body: string(signed), done: rc.RestoredAt.Add(-stdtime.Millisecond), gone: true},
		"no release of the key":             {status: http.StatusNotFound, body: `{"error":{"category":"operational","code":"key_not_released","message":"no key genome-x was released to this destination"}}`, gone: true},
		"it is restored now":                {status: http.StatusConflict, body: `{"error":{"category":"operational","code":"restore_in_progress","message":"restore not complete"}}`, gone: true},
		"that failed":                       {status: http.StatusUnprocessableEntity, body: string(failed), gone: true},
		"that failed, unsigned":             {status: http.StatusUnprocessableEntity, body: `{"error":{"category":"integrity","code":"restore_failed","message":"restore failed"}}`, gone: true},
		"an error of the destination's":     {status: http.StatusInternalServerError, body: `{"error":"cannot tell whether the restore of key genome-x stands"}`, unknown: true},
		"a refusal of the caller":           {status: http.StatusUnauthorized, body: `{"error":"bearer token missing or invalid"}`, unknown: true},
		"no such route":                     {status: http.StatusNotFound, body: "404 page not found", unknown: true},
		"no receipt":                        {status: http.StatusOK, body: `{}`, unknown: true},
		"a receipt that does not read":      {status: http.StatusOK, body: `{"receipt":"bm8=","evidence":"bm8="}`, unknown: true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "genome-x", r.URL.Query().Get("key_id"))
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		gone, err := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()}).RestoreGone(context.Background(), srv.URL, "genome-x", tc.done)
		srv.Close()
		require.Equal(t, tc.gone, gone, name)
		require.Equal(t, tc.unknown, err != nil, "%s: %v", name, err)
	}
	gone, err := NewHTTPTransport(HTTPTransportConfig{}).RestoreGone(context.Background(), "http://127.0.0.1:1", "genome-x", rc.RestoredAt)
	require.Error(t, err, "nobody there")
	require.False(t, gone)
}

// A source can require the destination to have proved the model works.
func TestConfirmRestore_RequiresAGateVerdict(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	confirm := func(g *receipt.Gate, require string) (ConfirmResult, error) {
		r := receiptFor(rel, "dek-1")
		r.Gate = g
		c := *f.coord
		c.receipts = &fakeReceipts{signed: sign(t, r, f.destProducer)}
		return c.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1", RequireGate: require})
	}
	eq := &receipt.Gate{Level: receipt.GateEquivalent, Door: "native float", Fixtures: 16, MaxAbsErr: 1e-4, Atol: 1e-2, Rtol: 1e-3}

	res, err := confirm(eq, receipt.GateEquivalent)
	require.NoError(t, err)
	require.Equal(t, receipt.GateEquivalent, res.Receipt.Gate.Level)
	last := f.auditChain.events[len(f.auditChain.events)-1]
	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(last.Payload, &p))
	require.Equal(t, receipt.GateEquivalent, p.Gate.Level)
	require.Equal(t, receipt.GateEquivalent, p.RequiredGate)

	before := len(f.auditChain.events)
	_, err = confirm(eq, receipt.GateExact)
	require.ErrorContains(t, err, "gate verdict EQUIVALENT; EXACT or better is required")
	_, err = confirm(nil, receipt.GateEquivalent)
	require.ErrorContains(t, err, "no gate verdict")
	_, err = confirm(&receipt.Gate{Level: receipt.GateFail, Fixtures: 16, MaxAbsErr: 7}, receipt.GateEquivalent)
	require.ErrorContains(t, err, "gate verdict FAIL")
	_, err = confirm(eq, "MAYBE")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	require.Len(t, f.auditChain.events, before, "refused confirmations record nothing")
}
