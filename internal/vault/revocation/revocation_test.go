// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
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

// keyOf is a key as a person's is, of those bytes.
func keyOf(raw ...byte) crypto.SuitePublicKey {
	return crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: raw}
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
	_, key := operatorKey(t)
	now, err = Sign(List{Serial: 10, IssuedAt: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), StopAll: true, Reason: "an intrusion is being looked into", SigningKeyID: "operator-1"}, key)
	require.NoError(t, err)
	v, err = ask()
	require.NoError(t, err)
	require.False(t, v.Authorized)
	require.Contains(t, v.Reason, "an intrusion is being looked into")
	require.Equal(t, 1, inner.calls, "what the list refuses never reaches the allow-list")
	version, list := g.Under()
	require.Equal(t, "xcc-2026-09-14;revocation=10", version)
	require.Equal(t, version, g.PolicyVersion())
	require.Equal(t, kms.PolicyList{StopSHA256: hex.EncodeToString(now.Digest()), StopKeyID: "operator-1", StopKeySHA256: keyDigest(key.Public().Bytes)}, list,
		"and the record names the very list, and who signed it")

	// The file is put back as it was before the stop: nothing is released
	// under an older list, and the stop stands.
	now = List{Serial: 9}
	v, err = ask()
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.ErrorContains(t, err, "serial 9, older than serial 10 already applied (rollback refused)")
	require.False(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
	require.Equal(t, version, g.PolicyVersion())

	// The list cannot be read: no verdict, and nothing released.
	now, unreadable = List{Serial: 11}, errors.New("list_path: no such file")
	v, err = ask()
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.ErrorContains(t, err, "the operator's stop list could not be read, and without a valid list nothing is released")
	require.ErrorContains(t, err, "no such file")
	require.False(t, v.Authorized)
	require.Equal(t, 1, inner.calls)
	require.Equal(t, version, g.PolicyVersion(), "a list that was not read is not applied")

	// The operator lifts the stop with a newer list.
	unreadable = nil
	v, err = ask()
	require.NoError(t, err)
	require.True(t, v.Authorized)
	require.Equal(t, 2, inner.calls)
	require.Equal(t, "xcc-2026-09-14;revocation=11", g.PolicyVersion())
	require.Equal(t, 5, reads, "read once for each decision asked")

	// Whoever releases by it may hold the list as it is until the release is on
	// the record (kms.HeldPolicy): by the host's own means, where it has any.
	g.Hold()()
	held := 0
	require.Same(t, g, g.HeldBy(func() func() { held++; return func() { held-- } }))
	done := g.Hold()
	require.Equal(t, 1, held)
	done()
	require.Zero(t, held)

	// A gate made with one list applies that list for as long as it lives.
	fixed := NewGate(inner, List{Serial: 3, StopAll: true})
	now = List{Serial: 12}
	v, err = fixed.AuthorizeKeyRelease(tee.ProviderSimulated, make([]byte, 32), "dec", []ids.KeyID{"k"})
	require.NoError(t, err)
	require.False(t, v.Authorized)
	require.Equal(t, "xcc-2026-09-14;revocation=3", fixed.PolicyVersion())
	require.Equal(t, 5, reads)
}

// signedAs is l as a host reads it, signed under that name.
func signedAs(t *testing.T, key *crypto.SigningKey, name string, l List) []byte {
	t.Helper()
	l.IssuedAt, l.SigningKeyID = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), name
	signed, err := Sign(l, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	return raw
}

// digestOf is the digest by which a record names a list.
func digestOf(t *testing.T, raw []byte) string {
	t.Helper()
	l, err := decode(raw)
	require.NoError(t, err)
	return l.Under().StopSHA256
}

func event(kind audit_event.Kind, policyVersion string) audit_event.AuditEvent {
	payload, _ := json.Marshal(map[string]string{"policy_version": policyVersion})
	return audit_event.AuditEvent{Kind: kind, Payload: payload}
}

// A host's audit log is its memory of the operator's stop: every record that
// names a list is read for it, a decision by the list's serial and digest, an
// act at a console by the list whole, the closing of a segment by the newest
// of both; and with it who holds the stop. A record of v0.15.0 has less.
func TestNamed_TheRecordsThatNameTheOperatorsList(t *testing.T) {
	t.Parallel()
	_, key := operatorKey(t)
	list, before := signedAs(t, key, "stop@aa", List{Serial: 8, StopAll: true}), FileDigest([]byte("the list before it"))
	whole := Newest{Serial: 8, Digest: digestOf(t, list), Signed: list, Replaces: before, Holder: HolderOf(keyOf(0xa1), "stop@aa")}
	by := Holder{KeySHA256: "k", SignsAs: "stop"} // who signed the list that a record of a decision names
	record := func(kind audit_event.Kind, payload string) audit_event.AuditEvent {
		return audit_event.AuditEvent{Kind: kind, Payload: []byte(payload)}
	}
	brought := `"by_key_hex":"a1","serial":8,"list":"` + base64.StdEncoding.EncodeToString(list) + `","replaces_sha256":"` + before + `"`
	closed, err := json.Marshal(map[string]any{"segment": "x", "operator_stop": whole})
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		e    audit_event.AuditEvent
		want Newest
	}{
		"a key released":                   {record(audit_event.KindKeyReleaseAuthorized, `{"policy_version":"v1;revocation=3","stop_sha256":"d3","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 3, Digest: "d3", Holder: by}},
		"a key refused":                    {record(audit_event.KindKeyReleaseDenied, `{"policy_version":"v1;revocation=7","stop_sha256":"d7","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 7, Digest: "d7", Holder: by}},
		"a key released by v0.15.0":        {event(audit_event.KindKeyReleaseAuthorized, "v1;revocation=3"), Newest{Serial: 3}},
		"a release under no list":          {event(audit_event.KindKeyReleaseAuthorized, "v1-without-a-list"), Newest{}},
		"a serial of more figures":         {event(audit_event.KindKeyReleaseDenied, "v1;revocation=19"), Newest{Serial: 19}},
		"the greatest serial":              {event(audit_event.KindKeyReleaseDenied, "v1;revocation=18446744073709551615"), Newest{Serial: math.MaxUint64}},
		"a serial past the greatest":       {event(audit_event.KindKeyReleaseDenied, "v1;revocation=18446744073709551616"), Newest{}},
		"what decides nothing":             {event(audit_event.KindCrossCloudHandshakeInitiated, "ignored;revocation=99"), Newest{}},
		"a job admitted or refused":        {record(audit_event.KindTrustEvaluated, `{"stop_serial":4,"stop_sha256":"d4","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 4, Digest: "d4", Holder: by}},
		"a key without its name":           {record(audit_event.KindTrustEvaluated, `{"stop_serial":4,"stop_sha256":"d4","stop_key_sha256":"k"}`), Newest{Serial: 4, Digest: "d4"}},
		"a name without its key":           {record(audit_event.KindTrustEvaluated, `{"stop_serial":4,"stop_sha256":"d4","stop_key_id":"stop"}`), Newest{Serial: 4, Digest: "d4"}},
		"a job where there is no stop":     {record(audit_event.KindTrustEvaluated, `{"verdict":"admitted"}`), Newest{}},
		"an answer released":               {record(audit_event.KindReleaseDecided, `{"release":true,"stop_serial":11,"stop_sha256":"d1","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 11, Digest: "d1", Holder: by}},
		"a failover decided":               {record(audit_event.KindFailoverDecided, `{"stop_serial":5,"stop_sha256":"d5","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 5, Digest: "d5", Holder: by}},
		"a failover not completed":         {record(audit_event.KindFailoverNotCompleted, `{"stop_serial":6,"stop_sha256":"d6","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 6, Digest: "d6", Holder: by}},
		"a decision of v0.15.0":            {record(audit_event.KindFailoverDecided, `{"stop_serial":5}`), Newest{Serial: 5}},
		"a custodian the operator removed": {record(audit_event.KindCustodianLost, `{"removal":{"list_serial":9,"list_sha256":"d9","list_key_id":"stop","list_key_sha256":"k"}}`), Newest{Serial: 9, Digest: "d9", Holder: by}},
		"a custodian not removed longer":   {record(audit_event.KindCustodianHeard, `{"removal":{"list_serial":10,"list_sha256":"d0"}}`), Newest{Serial: 10, Digest: "d0"}},
		"the first list at a console":      {record(audit_event.KindConsoleAction, `{"action":"stop_ready",`+brought+`}`), whole},
		"a stop at a console":              {record(audit_event.KindConsoleAction, `{"action":"stop_set",`+brought+`}`), whole},
		"a stop lifted there":              {record(audit_event.KindConsoleAction, `{"action":"stop_lifted",`+brought+`}`), whole},
		"a stop at a console of v0.15.0":   {record(audit_event.KindConsoleAction, `{"action":"stop_set","serial":8,"list_sha256":"`+FileDigest(list)+`"}`), Newest{Serial: 8, SHA256: FileDigest(list)}},
		"another act there":                {record(audit_event.KindConsoleAction, `{"action":"person_removed",`+brought+`}`), Newest{}},
		"another act there, under a list":  {record(audit_event.KindConsoleAction, `{"action":"model_released","stop_serial":12,"stop_sha256":"d2","stop_key_id":"stop","stop_key_sha256":"k"}`), Newest{Serial: 12, Digest: "d2", Holder: by}},
		"a stop there, by no key":          {record(audit_event.KindConsoleAction, `{"action":"stop_set","by_key_hex":"no key","list":"`+base64.StdEncoding.EncodeToString(list)+`"}`), Newest{Serial: 8, Digest: whole.Digest, Signed: list}},
		"the first owner, given the stop":  {record(audit_event.KindConsoleAction, `{"action":"person_joined","by_key_hex":"b2","public_key_hex":"a1","holds_stop":true,"sign_as":"stop@aa"}`), Newest{Holder: whole.Holder}},
		"the first owner at v0.15.0":       {record(audit_event.KindConsoleAction, `{"action":"person_joined","public_key_hex":"a1","holds_stop":true}`), Newest{Holder: HolderOf(keyOf(0xa1), "")}},
		"another person who joins":         {record(audit_event.KindConsoleAction, `{"action":"person_joined","public_key_hex":"c3","stop_serial":2,"stop_sha256":"d2"}`), Newest{Serial: 2, Digest: "d2"}},
		"a segment closed":                 {audit_event.AuditEvent{Kind: audit_event.KindAuditSegmentClosed, Payload: closed}, whole},
		"a segment closed by v0.15.0":      {record(audit_event.KindAuditSegmentClosed, `{"segment":"x"}`), Newest{}},
		"a record that does not read":      {record(audit_event.KindKeyReleaseDenied, "not json"), Newest{}},
		"an act that does not read":        {record(audit_event.KindConsoleAction, "not json"), Newest{}},
		"a record that reads in part":      {record(audit_event.KindKeyReleaseDenied, `{"policy_version":"v1;revocation=3","stop_sha256":3}`), Newest{}},
		"an act that reads in part":        {record(audit_event.KindConsoleAction, `{"action":"model_released","stop_serial":12,"stop_sha256":3}`), Newest{}},
	} {
		require.Equal(t, tc.want, Named(tc.e), name)
	}

	events := []audit_event.AuditEvent{
		event(audit_event.KindKeyReleaseAuthorized, "v1;revocation=3"),
		record(audit_event.KindTrustEvaluated, `{"stop_serial":8}`),
		record(audit_event.KindConsoleAction, `{"action":"stop_set",`+brought+`}`),
		event(audit_event.KindKeyReleaseDenied, "v1;revocation=8"),
		event(audit_event.KindKeyReleaseDenied, "v1;revocation=7"),
	}
	require.Equal(t, whole, OnRecord(events), "the newest, and whole where one record holds it")
	byHand := record(audit_event.KindFailoverDecided, `{"stop_serial":9,"stop_sha256":"d9"}`)
	require.Equal(t, Newest{Serial: 9, Digest: "d9", Holder: whole.Holder}, OnRecord(append(events, byHand)), "a newer one, placed by hand: whoever holds the stop holds it still")
	require.Zero(t, OnRecord(nil))

	// Of a list whose file's digest alone is on the record, that is what is
	// known, whichever record of it comes first.
	digest := record(audit_event.KindConsoleAction, `{"action":"stop_set","serial":8,"list_sha256":"`+FileDigest(list)+`"}`)
	for _, events := range [][]audit_event.AuditEvent{{events[0], events[1], digest}, {digest, events[1]}} {
		require.Equal(t, Newest{Serial: 8, SHA256: FileDigest(list)}, OnRecord(events))
	}
}

// Putting an older list back undoes no stop. What a host reads in the list's
// place is held to the newest list it went by: the newest is in force where
// the file is the very one it took the place of — it was put on the record
// and the process ended before its file was written, or somebody put that
// file back —, and any other that is older, or another of its serial, is no
// list at all.
func TestNewest_InForce(t *testing.T) {
	t.Parallel()
	pub, key := operatorKey(t)
	sign := func(l List) []byte { t.Helper(); return signedAs(t, key, "operator-1", l) }
	second, third := sign(List{Serial: 2}), sign(List{Serial: 3})
	otherThird, fourth, otherFourth := sign(List{Serial: 3, Reason: "another"}), sign(List{Serial: 4, StopAll: true}), sign(List{Serial: 4})
	fifth := sign(List{Serial: 5})
	var spaced bytes.Buffer
	require.NoError(t, json.Indent(&spaced, fourth, "", "  "))
	stopped := Newest{Serial: 4, Digest: digestOf(t, fourth), Signed: fourth, Replaces: FileDigest(third)}

	for name, tc := range map[string]struct {
		went Newest
		file []byte
		want []byte // the list in force; nil where there is none
		says string
	}{
		"nothing gone by, a list":                       {Newest{}, third, third, ""},
		"nothing gone by, no list":                      {Newest{}, nil, nil, "revocation: decode: "},
		"a list placed by hand, still there":            {Newest{Serial: 3}, third, third, ""},
		"a list placed by hand, by its digest":          {Newest{Serial: 3, Digest: digestOf(t, third)}, third, third, ""},
		"a list placed by hand, another of its serial":  {Newest{Serial: 3, Digest: digestOf(t, third)}, otherThird, nil, "another list of serial 3 than the one this host went by (rollback refused)"},
		"a list placed by hand, written with spaces":    {Newest{Serial: 4, Digest: digestOf(t, fourth)}, spaced.Bytes(), spaced.Bytes(), ""},
		"a list placed by hand, a newer one":            {Newest{Serial: 3}, fourth, fourth, ""},
		"a list placed by hand, an older one":           {Newest{Serial: 3}, second, nil, "list serial 2 is older than serial 3 this host went by (rollback refused)"},
		"a list placed by hand, gone":                   {Newest{Serial: 3}, nil, nil, "revocation: decode: "},
		"a stop at a console, in its place":             {stopped, fourth, fourth, ""},
		"a stop at a console, written with spaces":      {stopped, spaced.Bytes(), spaced.Bytes(), ""},
		"a stop at a console, the list before it back":  {stopped, third, fourth, ""},
		"a stop at a console, another list before it":   {stopped, otherThird, nil, "list serial 3 is older than serial 4 this host went by (rollback refused)"},
		"a stop at a console, a list long before it":    {stopped, second, nil, "list serial 2 is older than serial 4 this host went by (rollback refused)"},
		"a stop at a console, another of its serial":    {stopped, otherFourth, nil, "another list of serial 4 than the one this host went by (rollback refused)"},
		"a stop at a console, a newer one by hand":      {stopped, fifth, fifth, ""},
		"a stop at a console, no list":                  {stopped, nil, nil, "revocation: decode: "},
		"a stop at a console, what does not read":       {stopped, []byte("{"), nil, "revocation: decode: "},
		"a stop known by its digest, the one before it": {Newest{Serial: 4, SHA256: FileDigest(fourth), Replaces: FileDigest(third)}, third, nil, "list serial 3 is older than serial 4 this host went by (rollback refused)"},
		"the first list there, not written yet":         {Newest{Serial: 4, Digest: digestOf(t, fourth), Signed: fourth}, nil, fourth, ""},
		"the first list there, a file that is empty":    {Newest{Serial: 4, Digest: digestOf(t, fourth), Signed: fourth}, []byte{}, fourth, ""},
	} {
		list, signed, err := tc.went.InForce(tc.file, Signer{Key: pub, KeyID: "operator-1"})
		if tc.want == nil {
			require.ErrorContains(t, err, tc.says, name)
			require.Equal(t, strings.Contains(tc.says, "rollback refused"), errors.Is(err, ErrRollback), name)
			require.Nil(t, signed, name)
			require.Zero(t, list.Serial, name)
			continue
		}
		require.NoError(t, err, name)
		require.Equal(t, tc.want, signed, name)
		require.True(t, list.Is(tc.want), name)
	}

	// The list a host went by is held to the operator's key as any other.
	stranger, _ := operatorKey(t)
	_, _, err := stopped.InForce(third, Signer{Key: stranger, KeyID: "operator-1"})
	require.Error(t, err)
}

// A list names no host, and one person holds the stop of several servers with
// one key: a list they signed for one of them, brought to another, would lift
// a stop there that they did not lift. So a host's lists have a name of their
// own, and under the name that hosts share a list is good where the host's own
// record knows it.
func TestNewest_AListOfAnotherHosts(t *testing.T) {
	t.Parallel()
	pub, key := operatorKey(t)
	sign := func(name string, l List) []byte { t.Helper(); return signedAs(t, key, name, l) }
	const own, shared, others = "stop@aa", "stop", "stop@bb"
	host := Signer{Key: pub, KeyID: own, Shared: shared}
	ofOwn, ofShared, ofAnother := sign(own, List{Serial: 5}), sign(shared, List{Serial: 5}), sign(others, List{Serial: 5})
	stop := sign(own, List{Serial: 4, StopAll: true})
	stopped := Newest{Serial: 4, Digest: digestOf(t, stop), Signed: stop}

	for name, tc := range map[string]struct {
		went Newest
		file []byte
		says string // empty where the file is in force
	}{
		"the host's own, by hand":                     {stopped, ofOwn, ""},
		"the host's own, and nothing gone by":         {Newest{}, ofOwn, ""},
		"under the shared name, by hand":              {stopped, ofShared, `list serial 5 is signed under "stop", as lists of other hosts are, and is not on this host's record (a list of another host's is not taken): one that is put here by hand is signed under "stop@aa"`},
		"under the shared name, and nothing gone by":  {Newest{}, ofShared, ""},
		"under the shared name, after the first":      {Newest{Serial: 1}, ofShared, "a list of another host's is not taken"},
		"under another's name, and nothing gone by":   {Newest{}, ofAnother, "a list of another host's is not taken"},
		"under the shared name, whole on the record":  {Newest{Serial: 5, Digest: digestOf(t, ofShared), Signed: ofShared}, ofShared, ""},
		"under the shared name, by its digest":        {Newest{Serial: 5, SHA256: FileDigest(ofShared)}, ofShared, ""},
		"under the shared name, by another's digest":  {Newest{Serial: 5, SHA256: FileDigest(ofOwn)}, ofShared, "another list of serial 5 than the one this host went by (rollback refused)"},
		"under the shared name, by its serial":        {Newest{Serial: 5}, ofShared, ""},
		"under another host's name, by hand":          {stopped, ofAnother, `list serial 5 is signed under "stop@bb", as lists of other hosts are`},
		"under another host's name, by its serial":    {Newest{Serial: 5}, ofAnother, "a list of another host's is not taken"},
		"under a name before this one, on the record": {Newest{Serial: 5, Digest: digestOf(t, ofAnother), Signed: ofAnother}, ofAnother, ""},
		"under a name that nobody gave":               {Newest{Serial: 5}, sign("operator-1", List{Serial: 5}), `list is signed by "operator-1"; this authority trusts "stop@aa"`},
		"under a name that only begins like it":       {Newest{Serial: 5}, sign("stopped", List{Serial: 5}), `"stopped"`},
	} {
		list, signed, err := tc.went.InForce(tc.file, host)
		if tc.says != "" {
			require.ErrorContains(t, err, tc.says, name)
			require.Nil(t, signed, name)
			require.Zero(t, list.Serial, name)
			var another *AnotherHosts
			if errors.As(err, &another) { // whoever holds the stop signs the next one over it
				require.Equal(t, tc.file, another.Signed, name)
				require.True(t, another.List.Is(tc.file), name)
			}
			continue
		}
		require.NoError(t, err, name)
		require.Equal(t, tc.file, signed, name)
	}

	// From the hands of whoever holds the stop the host takes both names, and
	// no other.
	for raw, says := range map[string]string{string(ofOwn): "", string(ofShared): "", string(ofAnother): `"stop@bb"`} {
		_, err := host.Parse([]byte(raw))
		if says == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, says)
		}
	}
	_, err := host.Parse([]byte("{"))
	require.ErrorContains(t, err, "revocation: decode: ", "what is no list is told as that, and not as one of another name")
	// A host with no name of its own has the one that is configured.
	_, err = Signer{Key: pub, KeyID: shared}.Parse(ofOwn)
	require.Error(t, err)
	_, _, err = Newest{Serial: 5}.InForce(ofAnother, Signer{Key: pub, KeyID: shared})
	require.Error(t, err)

	require.Equal(t, own, stopped.SignedUnder())
	require.Empty(t, Newest{Serial: 4}.SignedUnder())
}

// What is known of the newest list only grows: a record that says less of it
// takes nothing back, and one of an older list says nothing of it. Who holds
// the stop is whoever signed the newest, or was given the stop last; and of
// one holder the key that one record has and the name that another has are
// both known.
func TestNewest_Take(t *testing.T) {
	t.Parallel()
	first, second := HolderOf(keyOf(0xa1), "stop@aa"), HolderOf(keyOf(0xb2), "stop-2@aa")
	other := HolderOf(crypto.SuitePublicKey{Suite: crypto.SuiteECDSAP384SHA384, Bytes: []byte{0xc3}}, "stop@aa")
	byDigest := func(h Holder) Holder { h.KeyHex, h.KeySuite = "", ""; return h } // as the record of a decision names them
	before := func(h Holder) Holder { h.SignsAs = ""; return h }                  // as v0.15.0 recorded who is given the stop
	whole := Newest{Serial: 5, Digest: "d5", Signed: []byte("a list"), Replaces: "the file before it", Holder: second}
	for name, tc := range map[string]struct{ went, comes, want Newest }{
		"none, then one":                    {Newest{}, Newest{Serial: 5}, Newest{Serial: 5}},
		"a newer one":                       {whole, Newest{Serial: 6, Digest: "d6"}, Newest{Serial: 6, Digest: "d6", Holder: second}},
		"an older one, whole":               {Newest{Serial: 6}, whole, Newest{Serial: 6, Holder: second}},
		"an older one, by its digest":       {Newest{Serial: 6}, Newest{Serial: 5, Digest: "d5"}, Newest{Serial: 6}},
		"none":                              {whole, Newest{}, whole},
		"by its serial, then whole":         {Newest{Serial: 5, SHA256: "aa", Digest: "d5", Holder: first}, whole, whole},
		"whole, then by its serial":         {whole, Newest{Serial: 5}, whole},
		"whole, then by a digest":           {whole, Newest{Serial: 5, Digest: "another", SHA256: "aa"}, whole},
		"whole, then whole again":           {whole, Newest{Serial: 5, Digest: "d5", Signed: whole.Signed, Replaces: "itself"}, whole},
		"by its serial, then by its digest": {Newest{Serial: 5}, Newest{Serial: 5, Digest: "d5"}, Newest{Serial: 5, Digest: "d5"}},
		"by its file, then by its digest":   {Newest{Serial: 5, SHA256: "aa"}, Newest{Serial: 5, Digest: "d5"}, Newest{Serial: 5, Digest: "d5", SHA256: "aa"}},
		"by its digest, then by its file":   {Newest{Serial: 5, Digest: "d5"}, Newest{Serial: 5, SHA256: "aa"}, Newest{Serial: 5, Digest: "d5", SHA256: "aa"}},
		"by its digest, then by another":    {Newest{Serial: 5, Digest: "d5", SHA256: "aa"}, Newest{Serial: 5, Digest: "another", SHA256: "bb"}, Newest{Serial: 5, Digest: "d5", SHA256: "aa"}},
		"a holder":                          {Newest{Serial: 5}, Newest{Holder: first}, Newest{Serial: 5, Holder: first}},
		"another holder":                    {Newest{Serial: 5, Holder: first}, Newest{Holder: second}, Newest{Serial: 5, Holder: second}},
		"another holder, by a newer list":   {Newest{Serial: 5, Holder: first}, Newest{Serial: 6, Digest: "d6", Holder: byDigest(second)}, Newest{Serial: 6, Digest: "d6", Holder: byDigest(second)}},
		"another, by an older list":         {Newest{Serial: 6, Digest: "d6", Holder: first}, whole, Newest{Serial: 6, Digest: "d6", Holder: first}},
		"another, by the first list":        {Newest{Serial: 2, Digest: "d2", Holder: first}, Newest{Serial: 1, Digest: "d1", Holder: second}, Newest{Serial: 2, Digest: "d2", Holder: first}},
		"the same holder, by the digest":    {Newest{Serial: 5, Holder: first}, Newest{Serial: 6, Digest: "d6", Holder: byDigest(first)}, Newest{Serial: 6, Digest: "d6", Holder: first}},
		"the same, whose key is of a suite": {Newest{Serial: 5, Holder: other}, Newest{Serial: 6, Digest: "d6", Holder: byDigest(other)}, Newest{Serial: 6, Digest: "d6", Holder: other}},
		"the same, of whom more is known":   {Newest{Serial: 5, Holder: byDigest(first)}, Newest{Serial: 5, Digest: "d5", Holder: first}, Newest{Serial: 5, Digest: "d5", Holder: first}},
		"the same, whom v0.15.0 named":      {Newest{Holder: before(first)}, Newest{Serial: 1, Digest: "d1", Holder: byDigest(first)}, Newest{Serial: 1, Digest: "d1", Holder: first}},
		"the same, named by v0.15.0 again":  {Newest{Serial: 5, Holder: first}, Newest{Holder: before(first)}, Newest{Serial: 5, Holder: first}},
		"the same, under another name":      {Newest{Serial: 5, Holder: first}, Newest{Serial: 6, Digest: "d6", Holder: Holder{KeySHA256: first.KeySHA256, SignsAs: "stop"}}, Newest{Serial: 6, Digest: "d6", Holder: HolderOf(keyOf(0xa1), "stop")}},
	} {
		n := tc.went
		n.Take(tc.comes)
		require.Equal(t, tc.want, n, name)
	}
}

// A host may have to put the key of whoever signs its lists back in its place.
// It knows that key by its suite, too: from the list that it read, and from the
// record of that.
func TestHolder_Key(t *testing.T) {
	t.Parallel()
	for _, suite := range crypto.Suites() {
		if suite.Available() != nil {
			continue
		}
		priv, err := crypto.GenerateSigningKey(suite, nil)
		require.NoError(t, err)
		l, err := Parse(signedAs(t, priv, "stop@aa", List{Serial: 1}), priv.Public(), "stop@aa")
		require.NoError(t, err)
		raw, err := json.Marshal(AsRead(l))
		require.NoError(t, err)
		require.Equal(t, suite != crypto.SuiteEd25519, strings.Contains(string(raw), `"key_suite":`), "every host before knew of one suite, and of no such field")
		var onRecord Newest
		require.NoError(t, json.Unmarshal(raw, &onRecord))
		key, err := onRecord.Holder.Key()
		require.NoError(t, err)
		require.Equal(t, priv.Public(), key)
	}
	_, err := Holder{KeyHex: "no key"}.Key()
	require.Error(t, err)
	_, err = Holder{KeyHex: "a1", KeySuite: "none-such"}.Key()
	require.ErrorContains(t, err, "none-such")
}

// Two lists of one serial are told apart once one of them was read, though a
// record of v0.15.0 says no more than the serial.
func TestNewest_WhatThisRunRead(t *testing.T) {
	t.Parallel()
	pub, key := operatorKey(t)
	by := Signer{Key: pub, KeyID: "operator-1"}
	stop, lifted := signedAs(t, key, "operator-1", List{Serial: 4, StopAll: true}), signedAs(t, key, "operator-1", List{Serial: 4})

	went := Newest{Serial: 4}
	list, _, err := went.InForce(stop, by)
	require.NoError(t, err)
	went.Take(AsRead(list))
	require.Equal(t, list.Under(), went.Under(), "and what is done under it says which it was")
	require.Equal(t, HolderOf(pub, "operator-1"), went.Holder, "and from then on the host is held to whoever signed it")
	for _, says := range []Newest{{}, {Serial: 4}, AsBrought(list, stop, FileDigest(stop))} {
		went.Take(says)
		_, _, err = went.InForce(lifted, by)
		require.ErrorIs(t, err, ErrRollback)
	}
	list, _, err = went.InForce(stop, by)
	require.NoError(t, err)
	require.True(t, list.StopAll)
}

// A record names the list whole, or by its serial, its digest and its signer,
// and nothing where there is none: a host without an operator_stop, and one
// whose stop nobody holds yet. The signer is whose signature was verified, or
// made, here: a list that says who signed it is nobody's until then.
func TestList_Under(t *testing.T) {
	t.Parallel()
	require.Zero(t, List{}.Under())
	require.Zero(t, Newest{}.Under())
	require.Zero(t, Newest{Holder: HolderOf(keyOf(0xa1), "stop@aa")}.Under(), "somebody holds the stop, and has signed nothing yet")

	pub, key := operatorKey(t)
	stranger, _ := operatorKey(t)
	raw := signedAs(t, key, "stop@aa", List{Serial: 3, Reason: "a drill"})
	unverified, err := decode(raw)
	require.NoError(t, err)
	said := Under{StopSerial: 3, StopSHA256: hex.EncodeToString(unverified.Digest())}
	require.Equal(t, said, unverified.Under())
	require.Equal(t, Newest{Serial: 3, Digest: said.StopSHA256}, AsRead(unverified))
	refused, err := Parse(raw, stranger, "stop@aa")
	require.Error(t, err)
	require.Equal(t, said, refused.Under())

	said.StopKeyID, said.StopKeySHA256 = "stop@aa", keyDigest(pub.Bytes)
	for what, reads := range map[string]func() (List, error){
		"Parse":        func() (List, error) { return Parse(raw, pub, "stop@aa") },
		"Signer.Parse": func() (List, error) { return Signer{Key: pub, KeyID: "stop@aa", Shared: "stop"}.Parse(raw) },
		"InForce": func() (List, error) {
			l, _, err := Newest{}.InForce(raw, Signer{Key: pub, KeyID: "stop@aa", Shared: "stop"})
			return l, err
		},
		"Sign": func() (List, error) { return Sign(unverified, key) },
	} {
		l, err := reads()
		require.NoError(t, err, what)
		require.Equal(t, said, l.Under(), what)
		require.Equal(t, said, AsRead(l).Under(), what)
		require.Equal(t, HolderOf(pub, "stop@aa"), AsRead(l).Holder, what)
	}

	// Of the newest list no more is said than is known: v0.15.0 recorded the
	// number of a list, and who was given the stop without a name.
	for what, n := range map[string]Newest{
		"by its number": {Serial: 4, Holder: HolderOf(pub, "stop@aa")},
		"by no name":    {Serial: 4, Digest: "d4", Holder: HolderOf(pub, "")},
	} {
		require.Equal(t, Under{StopSerial: 4, StopSHA256: n.Digest}, n.Under(), what)
	}
}

// Whoever holds the stop is known by their key, and the key by the record:
// under a name that they sign a host's lists with it takes no other. The name
// is new where the key is: a host whose configuration has another name for
// the stop is bound to nothing that the record has under the one before.
func TestHolder_Fits(t *testing.T) {
	t.Parallel()
	pub, _ := operatorKey(t)
	other, _ := operatorKey(t)
	const own, shared = "stop@aa", "stop"
	server, plain := Signer{Key: pub, KeyID: own, Shared: shared}, Signer{Key: pub, KeyID: shared}
	for name, tc := range map[string]struct {
		has  Holder
		by   Signer
		fits bool
	}{
		"nobody on the record":                      {Holder{}, server, true},
		"their key":                                 {HolderOf(pub, own), server, true},
		"their key, by its digest":                  {Holder{KeySHA256: keyDigest(pub.Bytes), SignsAs: own}, server, true},
		"another key":                               {HolderOf(other, own), server, false},
		"another key, by its digest":                {Holder{KeySHA256: keyDigest(other.Bytes), SignsAs: own}, server, false},
		"another key under the shared name":         {HolderOf(other, shared), server, false},
		"another key, by the certificate before":    {HolderOf(other, "stop@bb"), server, false},
		"another key, under a name that is no more": {HolderOf(other, "stop-1@aa"), server, true},
		"another key, and v0.15.0 named none":       {HolderOf(other, ""), server, true},
		"another key, on a host without a name":     {HolderOf(other, shared), plain, false},
		"a server's name, on a host without one":    {HolderOf(other, own), plain, true},
	} {
		err := tc.has.Fits(tc.by)
		if tc.fits {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorContains(t, err, "a new key takes a new key ID", name)
		require.ErrorContains(t, err, tc.has.SignsAs, name)
	}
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
