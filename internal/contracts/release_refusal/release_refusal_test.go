// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package release_refusal

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// unencodableTime lies outside the year range RFC 3339 can express, so
// the canonical encoder refuses it. Validate accepts it: it is not the
// zero time.
var unencodableTime = time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)

func requireRefusal(t *testing.T, err error, category shared_errors.Category, code string) {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, category, shared_errors.CategoryOf(err), "category of %v", err)
	require.Equal(t, code, shared_errors.CodeOf(err), "code of %v", err)
}

func validFixture() ReleaseRefusal {
	return ReleaseRefusal{
		SchemaVersion:          SchemaVersionCurrent,
		RefusalID:              ids.DecisionID("xcc-ref-0001"),
		DecisionID:             ids.DecisionID("dec-0001"),
		RequestID:              ids.RequestID("xcc-req-0001"),
		RecipientKeySHA256:     bytes.Repeat([]byte{0x17}, RecipientKeyDigestLen),
		DestinationMeasurement: bytes.Repeat([]byte{0x42}, 48),
		KeyID:                  ids.KeyID("genome-s0123456789abcdef-g2-0123456789ab"),
		Index:                  2,
		Reason:                 "generation 2 was sealed at 2026-11-19T12:00:05Z, after the cutoff 2026-11-19T12:00:00Z",
		DecisionOpenMillis:     899_000,
		RefusedAt:              time.Date(2026, 11, 19, 12, 5, 0, 0, time.UTC),
		SigningKeyID:           ids.KeyID("custodian-2"),
		Signature:              []byte{0xFF},
		AuditEventID:           ids.AuditEventID("evt-xcc-den-0001"),
	}
}

func newStore(t *testing.T, kid ids.KeyID, purpose keys.Purpose) *keys.InMemoryStore {
	t.Helper()
	s := keys.NewInMemoryStore(shared_time.NewFakeClock(time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)))
	_, err := s.GenerateSigning(kid, purpose)
	require.NoError(t, err)
	return s
}

func signedFixture(t *testing.T, store *keys.InMemoryStore, kid ids.KeyID) ReleaseRefusal {
	t.Helper()
	r := validFixture()
	r.SigningKeyID, r.Signature = kid, []byte{0x00}
	require.NoError(t, r.SignWith(store))
	require.Greater(t, len(r.Signature), 1)
	return r
}

// A refusal signed under its custodian's key verifies under that key,
// and nothing it says can change afterwards: the handshake it was given
// in — the request, and the key the destination made for it — the
// generation, the custodian's place, the reason, the life left, or the
// signature itself.
func TestReleaseRefusal_SignAndVerify(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newStore(t, kid, keys.PurposeSigningAuthority)
	signed := signedFixture(t, store, kid)
	require.NoError(t, signed.Validate())
	require.NoError(t, signed.VerifySignature(store))

	for name, edit := range map[string]func(r *ReleaseRefusal){
		"the request":  func(r *ReleaseRefusal) { r.RequestID = "xcc-req-0002" },
		"the decision": func(r *ReleaseRefusal) { r.DecisionID = "dec-0002" },
		"the handshake key": func(r *ReleaseRefusal) {
			r.RecipientKeySHA256 = bytes.Repeat([]byte{0x18}, RecipientKeyDigestLen)
		},
		"the measurement": func(r *ReleaseRefusal) { r.DestinationMeasurement = bytes.Repeat([]byte{0x43}, 48) },
		"the generation":  func(r *ReleaseRefusal) { r.KeyID = "genome-s0123456789abcdef-g1-0123456789ab" },
		"the index":       func(r *ReleaseRefusal) { r.Index = 3 },
		"the reason":      func(r *ReleaseRefusal) { r.Reason = "another" },
		"the life left":   func(r *ReleaseRefusal) { r.DecisionOpenMillis++ },
		"when":            func(r *ReleaseRefusal) { r.RefusedAt = r.RefusedAt.Add(time.Second) },
		"its own id":      func(r *ReleaseRefusal) { r.RefusalID = "xcc-ref-0002" },
		"the audit event": func(r *ReleaseRefusal) { r.AuditEventID = "evt-other" },
		"a signature bit": func(r *ReleaseRefusal) {
			r.Signature = append([]byte(nil), r.Signature...)
			r.Signature[0] ^= 0x01
		},
		"a signature cut short": func(r *ReleaseRefusal) { r.Signature = r.Signature[:len(r.Signature)-1] },
	} {
		r := signed
		edit(&r)
		requireRefusal(t, r.VerifySignature(store), shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid)
		_ = name
	}

	// The signature is not among the bytes it covers.
	a, err := signed.CanonicalBytes()
	require.NoError(t, err)
	other := signed
	other.Signature = []byte{0x01, 0x02}
	b, err := other.CanonicalBytes()
	require.NoError(t, err)
	require.Equal(t, a, b)
	require.Contains(t, string(a), `"signature":null`)
}

// Every rule of form is refused as Structural with its own code, and the
// same refusal closes CanonicalBytes and VerifySignature: a refusal that
// is not well formed has no cover-bytes and nothing to verify.
func TestReleaseRefusal_Validate_Refusals(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newStore(t, kid, keys.PurposeSigningAuthority)
	rows := map[string]struct {
		edit func(r *ReleaseRefusal)
		code string
	}{
		"a schema version above the range":           {func(r *ReleaseRefusal) { r.SchemaVersion = SchemaVersionMax + 1 }, shared_errors.CodeSchemaVersionUnsupported},
		"no schema version":                          {func(r *ReleaseRefusal) { r.SchemaVersion = 0 }, shared_errors.CodeSchemaVersionUnsupported},
		"no refusal id":                              {func(r *ReleaseRefusal) { r.RefusalID = "" }, shared_errors.CodeRequiredFieldMissing},
		"no decision":                                {func(r *ReleaseRefusal) { r.DecisionID = "" }, shared_errors.CodeRequiredFieldMissing},
		"no request":                                 {func(r *ReleaseRefusal) { r.RequestID = "" }, shared_errors.CodeRequiredFieldMissing},
		"no handshake key":                           {func(r *ReleaseRefusal) { r.RecipientKeySHA256 = nil }, shared_errors.CodeFieldValueInvalid},
		"a handshake key digest too short":           {func(r *ReleaseRefusal) { r.RecipientKeySHA256 = r.RecipientKeySHA256[:31] }, shared_errors.CodeFieldValueInvalid},
		"a measurement of 31 bytes":                  {func(r *ReleaseRefusal) { r.DestinationMeasurement = r.DestinationMeasurement[:31] }, shared_errors.CodeFieldValueInvalid},
		"no measurement":                             {func(r *ReleaseRefusal) { r.DestinationMeasurement = nil }, shared_errors.CodeFieldValueInvalid},
		"no key":                                     {func(r *ReleaseRefusal) { r.KeyID = "" }, shared_errors.CodeRequiredFieldMissing},
		"index zero":                                 {func(r *ReleaseRefusal) { r.Index = 0 }, shared_errors.CodeFieldValueInvalid},
		"index 256":                                  {func(r *ReleaseRefusal) { r.Index = 256 }, shared_errors.CodeFieldValueInvalid},
		"no reason":                                  {func(r *ReleaseRefusal) { r.Reason = "" }, shared_errors.CodeFieldValueInvalid},
		"a reason of two lines":                      {func(r *ReleaseRefusal) { r.Reason = "one\ntwo" }, shared_errors.CodeFieldValueInvalid},
		"a reason with a carriage return":            {func(r *ReleaseRefusal) { r.Reason = "one\rtwo" }, shared_errors.CodeFieldValueInvalid},
		"a reason too long":                          {func(r *ReleaseRefusal) { r.Reason = strings.Repeat("r", MaxReason+1) }, shared_errors.CodeFieldValueInvalid},
		"a reason of spaces alone":                   {func(r *ReleaseRefusal) { r.Reason = " \t " }, shared_errors.CodeFieldValueInvalid},
		"a decision with nothing left":               {func(r *ReleaseRefusal) { r.DecisionOpenMillis = 0 }, shared_errors.CodeFieldValueInvalid},
		"a decision left open for longer than a day": {func(r *ReleaseRefusal) { r.DecisionOpenMillis = MaxDecisionOpenMillis + 1 }, shared_errors.CodeFieldValueInvalid},
		"a negative life":                            {func(r *ReleaseRefusal) { r.DecisionOpenMillis = -1 }, shared_errors.CodeFieldValueInvalid},
		"no time":                                    {func(r *ReleaseRefusal) { r.RefusedAt = time.Time{} }, shared_errors.CodeRequiredFieldMissing},
		"no signing key":                             {func(r *ReleaseRefusal) { r.SigningKeyID = "" }, shared_errors.CodeRequiredFieldMissing},
		"no signature":                               {func(r *ReleaseRefusal) { r.Signature = nil }, shared_errors.CodeRequiredFieldMissing},
		"no audit event":                             {func(r *ReleaseRefusal) { r.AuditEventID = "" }, shared_errors.CodeRequiredFieldMissing},
	}
	for name, row := range rows {
		r := validFixture()
		row.edit(&r)
		requireRefusal(t, r.Validate(), shared_errors.CategoryStructural, row.code)
		b, err := r.CanonicalBytes()
		requireRefusal(t, err, shared_errors.CategoryStructural, row.code)
		require.Nil(t, b, name)
		requireRefusal(t, r.VerifySignature(store), shared_errors.CategoryStructural, row.code)
	}

	// What it may be at its bounds.
	for _, n := range []int{32, 48, 64} {
		r := validFixture()
		r.DestinationMeasurement = make([]byte, n)
		require.NoError(t, r.Validate(), "%d-byte measurement", n)
	}
	r := validFixture()
	r.Index, r.Reason, r.DecisionOpenMillis = 255, strings.Repeat("r", MaxReason), MaxDecisionOpenMillis
	require.NoError(t, r.Validate())
	r.Index, r.DecisionOpenMillis = 1, 1
	require.NoError(t, r.Validate())
}

// A refusal whose time the canonical encoder cannot express has no
// cover-bytes, and is not signed.
func TestReleaseRefusal_UnencodableTime(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newStore(t, kid, keys.PurposeSigningAuthority)
	r := validFixture()
	r.RefusedAt = unencodableTime
	require.NoError(t, r.Validate())
	b, err := r.CanonicalBytes()
	requireRefusal(t, err, shared_errors.CategoryStructural, shared_errors.CodeFieldValueInvalid)
	require.Nil(t, b)
	r.SigningKeyID, r.Signature = kid, nil
	requireRefusal(t, r.SignWith(store), shared_errors.CategoryStructural, shared_errors.CodeFieldValueInvalid)
	require.Empty(t, r.Signature)
}

// SignWith refuses what it cannot sign, and passes the signer's own
// refusal through: Authority for a key the store does not hold, Integrity
// for the key held under another purpose. The refusal stays unsigned.
func TestReleaseRefusal_SignWith_Refusals(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newStore(t, kid, keys.PurposeSigningAuthority)
	auditOnly := newStore(t, kid, keys.PurposeSigningAudit)

	var none *ReleaseRefusal
	requireRefusal(t, none.SignWith(store), shared_errors.CategoryStructural, shared_errors.CodeRequiredFieldMissing)

	for name, row := range map[string]struct {
		edit     func(r *ReleaseRefusal)
		signer   keys.Signer
		category shared_errors.Category
		code     string
	}{
		"no signing key id":               {func(r *ReleaseRefusal) { r.SigningKeyID = "" }, store, shared_errors.CategoryStructural, shared_errors.CodeRequiredFieldMissing},
		"a key the store does not hold":   {func(r *ReleaseRefusal) { r.SigningKeyID = "nobody" }, store, shared_errors.CategoryAuthority, shared_errors.CodeRequiredFieldMissing},
		"the key under the audit purpose": {func(*ReleaseRefusal) {}, auditOnly, shared_errors.CategoryIntegrity, shared_errors.CodeFieldValueInvalid},
	} {
		r := validFixture()
		r.SigningKeyID, r.Signature = kid, nil
		row.edit(&r)
		requireRefusal(t, r.SignWith(row.signer), row.category, row.code)
		require.Empty(t, r.Signature, name)
	}
}

// VerifySignature refuses a nil resolver before any key is looked up,
// and passes the resolver's refusal through: a key it does not hold, the
// key under another purpose, the same key ID under another key.
func TestReleaseRefusal_VerifySignature_ResolverRefusals(t *testing.T) {
	t.Parallel()
	kid := ids.KeyID("custodian-2")
	store := newStore(t, kid, keys.PurposeSigningAuthority)
	signed := signedFixture(t, store, kid)

	requireRefusal(t, signed.VerifySignature(nil), shared_errors.CategoryStructural, shared_errors.CodeRequiredFieldMissing)
	empty := keys.NewInMemoryStore(shared_time.NewFakeClock(time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)))
	requireRefusal(t, signed.VerifySignature(empty), shared_errors.CategoryAuthority, shared_errors.CodeRequiredFieldMissing)
	requireRefusal(t, signed.VerifySignature(newStore(t, kid, keys.PurposeSigningAudit)), shared_errors.CategoryIntegrity, shared_errors.CodeFieldValueInvalid)
	requireRefusal(t, signed.VerifySignature(newStore(t, kid, keys.PurposeSigningAuthority)), shared_errors.CategoryIntegrity, shared_errors.CodeSignatureInvalid)
	require.NoError(t, signed.VerifySignature(store))
}

// On the wire a refusal is strict JSON: no field it does not know, and
// nothing after it. What it was encoded from comes back.
func TestReleaseRefusal_JSON(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(validFixture())
	require.NoError(t, err)
	var back ReleaseRefusal
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, validFixture(), back)

	for name, payload := range map[string]string{
		"something after it": string(raw) + " null",
		"a brace after it":   string(raw) + "}",
		"a bracket after it": string(raw) + "]",
		"an unknown field":   `{"schema_version":1,"extra":true}`,
		"not an object":      `"refusal"`,
	} {
		var r ReleaseRefusal
		requireRefusal(t, r.UnmarshalJSON([]byte(payload)), shared_errors.CategoryStructural, shared_errors.CodeFieldValueInvalid)
		_ = name
	}
	for _, payload := range []string{`{"schema_version":0}`, `{"schema_version":2}`, `{}`} {
		var r ReleaseRefusal
		requireRefusal(t, r.UnmarshalJSON([]byte(payload)), shared_errors.CategoryStructural, shared_errors.CodeSchemaVersionUnsupported)
	}

	// The names it travels under are part of the format.
	for _, field := range []string{`"schema_version":1`, `"refusal_id"`, `"decision_id"`, `"request_id"`, `"recipient_key_sha256"`,
		`"destination_measurement"`, `"key_id"`, `"index":2`, `"reason"`, `"decision_open_ms":899000`, `"refused_at"`, `"signing_key_id"`, `"signature"`, `"audit_event_id"`} {
		require.Contains(t, string(raw), field)
	}
	require.NotContains(t, string(raw), `"alg"`, "absent for ed25519")
}
