// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

var measured = make([]byte, 48) // an SEV-SNP-sized measurement

func operatorKey(t *testing.T) (crypto.SuitePublicKey, *crypto.SigningKey) {
	t.Helper()
	priv, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	pub := priv.Public()
	require.NoError(t, err)
	return pub, priv
}

func signed(t *testing.T, priv *crypto.SigningKey, l List) []byte {
	t.Helper()
	if l.IssuedAt.IsZero() {
		l.IssuedAt = time.Date(2026, 9, 14, 21, 0, 0, 0, time.UTC)
	}
	if l.SigningKeyID == "" {
		l.SigningKeyID = "operator-1"
	}
	s, err := Sign(l, priv)
	require.NoError(t, err)
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	return raw
}

func TestSignParse_RoundTrip(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	raw := signed(t, priv, List{Serial: 3, RevokedMeasurements: map[string][]string{"gcp-sev-snp": {hex.EncodeToString(measured)}}, Reason: "host compromised"})
	l, err := Parse(raw, pub, "operator-1")
	require.NoError(t, err)
	require.Equal(t, uint64(3), l.Serial)
	require.Equal(t, Schema, l.Schema)
}

// Only the operator's key, and only the list exactly as signed.
func TestParse_RefusesWhatTheOperatorDidNotSign(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	otherPub, otherPriv := operatorKey(t)
	good := signed(t, priv, List{Serial: 2, StopAll: true, Reason: "drill"})

	var flipped map[string]any
	require.NoError(t, json.Unmarshal(good, &flipped))
	flipped["stop_all"] = false // someone lifts the stop without the key
	lifted, err := json.Marshal(flipped)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		raw []byte
		pub crypto.SuitePublicKey
		kid string
	}{
		"edited after signing":   {lifted, pub, "operator-1"},
		"another operator's key": {signed(t, otherPriv, List{Serial: 2}), pub, "operator-1"},
		"wrong trusted key":      {good, otherPub, "operator-1"},
		"other signer id":        {good, pub, "operator-2"},
		"unknown field":          {[]byte(strings.Replace(string(good), `"schema"`, `"extra":1,"schema"`, 1)), pub, "operator-1"},
		"not json":               {[]byte("stop"), pub, "operator-1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(tc.raw, tc.pub, tc.kid)
			require.Error(t, err)
		})
	}
}

func TestSign_RefusesMalformedLists(t *testing.T) {
	t.Parallel()
	_, priv := operatorKey(t)
	at := time.Now()
	for name, l := range map[string]List{
		"serial 0":         {IssuedAt: at, SigningKeyID: "k"},
		"no issue time":    {Serial: 1, SigningKeyID: "k"},
		"no signer":        {Serial: 1, IssuedAt: at},
		"other schema":     {Schema: "v0", Serial: 1, IssuedAt: at, SigningKeyID: "k"},
		"unknown provider": {Serial: 1, IssuedAt: at, SigningKeyID: "k", RevokedMeasurements: map[string][]string{"my-enclave": {hex.EncodeToString(measured)}}},
		"not hex":          {Serial: 1, IssuedAt: at, SigningKeyID: "k", RevokedMeasurements: map[string][]string{"gcp-sev-snp": {"zz"}}},
		"truncated":        {Serial: 1, IssuedAt: at, SigningKeyID: "k", RevokedMeasurements: map[string][]string{"gcp-sev-snp": {hex.EncodeToString(measured[:20])}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Sign(l, priv)
			require.Error(t, err)
		})
	}
}

func TestDenies(t *testing.T) {
	t.Parallel()
	m := hex.EncodeToString(measured)
	revoked := List{Serial: 4, RevokedMeasurements: map[string][]string{"gcp-sev-snp": {m}}, Reason: "host compromised"}

	denied, why := revoked.Denies(tee.ProviderGCPSEVSNP, measured)
	require.True(t, denied)
	require.Contains(t, why, "revocation serial 4")
	require.Contains(t, why, "host compromised")

	denied, _ = revoked.Denies(tee.ProviderGCPSEVSNP, make([]byte, 32))
	require.False(t, denied, "another measurement is not revoked")
	denied, _ = revoked.Denies(tee.ProviderSimulated, measured)
	require.False(t, denied, "revocation is per provider")

	stop := List{Serial: 5, StopAll: true}
	denied, why = stop.Denies(tee.ProviderSimulated, make([]byte, 32))
	require.True(t, denied)
	require.Contains(t, why, "operator stop in force")
	require.Contains(t, why, "no reason given")
}

type countingPolicy struct{ calls int }

func (p *countingPolicy) AuthorizeKeyRelease(tee.Provider, []byte, ids.DecisionID, []ids.KeyID) (kms.PolicyVerdict, error) {
	p.calls++
	return kms.PolicyVerdict{Authorized: true, Reason: "allow-list match"}, nil
}
func (p *countingPolicy) PolicyVersion() string { return "xcc-2026-09-14" }

// The operator list is consulted first; what it refuses never reaches the
// allow-list.
func TestGate(t *testing.T) {
	t.Parallel()
	inner := &countingPolicy{}
	g := NewGate(inner, List{Serial: 9, StopAll: true, Reason: "drill"})
	v, err := g.AuthorizeKeyRelease(tee.ProviderSimulated, make([]byte, 32), "dec", []ids.KeyID{"k"})
	require.NoError(t, err)
	require.False(t, v.Authorized)
	require.Zero(t, inner.calls)
	require.Equal(t, "xcc-2026-09-14;revocation=9", g.PolicyVersion())
	require.Equal(t, uint64(9), g.Serial())

	g = NewGate(inner, List{Serial: 10})
	v, err = g.AuthorizeKeyRelease(tee.ProviderSimulated, make([]byte, 32), "dec", []ids.KeyID{"k"})
	require.NoError(t, err)
	require.True(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
}

// A gate that reads the operator's list anew takes each decision under the
// list as it stands then (ADR 0042, decision 10): a stop the operator
// issues while a custodian's decision is open stops its next release, and
// lifting it lets the next one through. A list that cannot be read, and
// one older than a list the gate has applied, release nothing: no verdict
// is given, and whoever asked comes again. Each decision on record names
// the list it was taken under.
func TestLiveGate(t *testing.T) {
	t.Parallel()
	inner := &countingPolicy{}
	now, unreadable := List{Serial: 9}, error(nil)
	reads := 0
	g := NewLiveGate(inner, now, func() (List, error) {
		reads++
		return now, unreadable
	})
	ask := func() (kms.PolicyVerdict, error) {
		return g.AuthorizeKeyRelease(tee.ProviderSimulated, make([]byte, 32), "dec", []ids.KeyID{"k"})
	}
	require.Equal(t, "xcc-2026-09-14;revocation=9", g.PolicyVersion(), "before any decision: the list the gate was made with")
	require.Zero(t, reads)

	v, err := ask()
	require.NoError(t, err)
	require.True(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
	require.Equal(t, 1, reads, "the list is read for the decision")

	// The operator stops everything while the gate lives.
	now = List{Serial: 10, StopAll: true, Reason: "an intrusion is being looked into"}
	v, err = ask()
	require.NoError(t, err)
	require.False(t, v.Authorized)
	require.Contains(t, v.Reason, "an intrusion is being looked into")
	require.Equal(t, 1, inner.calls, "what the list refuses never reaches the allow-list")
	require.Equal(t, uint64(10), g.Serial())
	require.Equal(t, "xcc-2026-09-14;revocation=10", g.PolicyVersion())

	// The file is put back as it was before the stop: nothing is released
	// under an older list, and the stop stands.
	now = List{Serial: 9}
	v, err = ask()
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.ErrorContains(t, err, "serial 9, older than serial 10 already applied (rollback refused)")
	require.False(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
	require.Equal(t, uint64(10), g.Serial())

	// The list cannot be read: no verdict, and nothing released.
	now, unreadable = List{Serial: 11}, errors.New("list_path: no such file")
	v, err = ask()
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.ErrorContains(t, err, "the operator's stop list could not be read, and without a valid list nothing is released")
	require.ErrorContains(t, err, "no such file")
	require.False(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
	require.Equal(t, uint64(10), g.Serial(), "a list that was not read is not applied")

	// The operator lifts the stop with a newer list.
	unreadable = nil
	v, err = ask()
	require.NoError(t, err)
	require.True(t, v.Authorized)
	require.Equal(t, 2, inner.calls)
	require.Equal(t, "xcc-2026-09-14;revocation=11", g.PolicyVersion())
	require.Equal(t, 5, reads, "read once for each decision asked")

	// A gate made with one list applies that list for as long as it lives.
	fixed := NewGate(inner, List{Serial: 3, StopAll: true})
	now = List{Serial: 12}
	v, err = fixed.AuthorizeKeyRelease(tee.ProviderSimulated, make([]byte, 32), "dec", []ids.KeyID{"k"})
	require.NoError(t, err)
	require.False(t, v.Authorized)
	require.Equal(t, uint64(3), fixed.Serial())
	require.Equal(t, 5, reads)
}

func event(kind audit_event.Kind, policyVersion string) audit_event.AuditEvent {
	payload, _ := json.Marshal(map[string]string{"policy_version": policyVersion})
	return audit_event.AuditEvent{Kind: kind, Payload: payload}
}

// Putting an older list back cannot undo a stop: the audit log remembers
// the newest serial any decision was made under.
func TestCheckNotRolledBack(t *testing.T) {
	t.Parallel()
	events := []audit_event.AuditEvent{
		event(audit_event.KindCrossCloudHandshakeInitiated, "ignored;revocation=99"),
		event(audit_event.KindKeyReleaseAuthorized, "v1;revocation=3"),
		event(audit_event.KindKeyReleaseDenied, "v1;revocation=7"),
		event(audit_event.KindKeyReleaseAuthorized, "v1-without-a-list"),
		{Kind: audit_event.KindKeyReleaseDenied, Payload: []byte("not json")},
	}
	require.Equal(t, uint64(7), HighestSerial(events))
	require.ErrorContains(t, CheckNotRolledBack(List{Serial: 6}, events), "rollback refused")
	require.NoError(t, CheckNotRolledBack(List{Serial: 7}, events))
	require.NoError(t, CheckNotRolledBack(List{Serial: 8}, events))
	require.Zero(t, HighestSerial(nil))
}

// A list read inside another document — a custodian's word carries it
// whole (ADR 0045, decision 2) — is held to the format as one Parse reads
// is: the operator's signature over a list of no form verifies nothing.
func TestList_VerifyHoldsAListReadInsideAnotherDocumentToItsForm(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	var l List
	require.NoError(t, json.Unmarshal(signed(t, priv, List{Serial: 4, StopAll: true, Reason: "incident review"}), &l))
	require.NoError(t, l.Verify(pub, "operator-1"))
	require.ErrorContains(t, l.Verify(pub, "operator-2"), "this authority trusts")

	// The same list with a measurement that is not hex, signed over as it
	// stands: only the operator's key could have made it, and it is refused.
	l.RevokedMeasurements = map[string][]string{"simulated": {"not hex"}}
	msg, err := l.signedBytes()
	require.NoError(t, err)
	l.Signature, err = priv.Sign(msg)
	require.NoError(t, err)
	require.ErrorContains(t, l.Verify(pub, "operator-1"), "is not hex")
}
