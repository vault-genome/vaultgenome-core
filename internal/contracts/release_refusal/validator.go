// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package release_refusal

import (
	"fmt"
	"strings"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// Validate holds a refusal to its form: the schema version; its own ID and the
// decision, the request, the key and the signing key it names; the digest
// of the handshake's key, a SHA-256; a measurement of 32, 48 or 64 bytes;
// an index from 1 to 255; a reason of one line; a decision with 1 to
// MaxDecisionOpenMillis milliseconds left; when it was made; a signature;
// and the audit event that records it. It does not verify the signature:
// that is VerifySignature's.
func (r ReleaseRefusal) Validate() error {
	missing := func(field string) error {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "release_refusal: "+field+" required", nil)
	}
	invalid := func(msg string) error {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "release_refusal: "+msg, nil)
	}
	switch {
	case r.SchemaVersion < SchemaVersionMin || r.SchemaVersion > SchemaVersionMax:
		return shared_errors.Structural(shared_errors.CodeSchemaVersionUnsupported, fmt.Sprintf("release_refusal: schema_version %d is outside the supported range (%d to %d)", r.SchemaVersion, SchemaVersionMin, SchemaVersionMax), nil)
	case r.RefusalID.IsZero():
		return missing("refusal_id")
	case r.DecisionID.IsZero():
		return missing("decision_id")
	case r.RequestID.IsZero():
		return missing("request_id")
	case len(r.RecipientKeySHA256) != RecipientKeyDigestLen:
		return invalid(fmt.Sprintf("recipient_key_sha256 must be %d bytes — the SHA-256 of the key the destination made for the handshake; got %d", RecipientKeyDigestLen, len(r.RecipientKeySHA256)))
	case len(r.DestinationMeasurement) != 32 && len(r.DestinationMeasurement) != 48 && len(r.DestinationMeasurement) != 64:
		return invalid(fmt.Sprintf("destination_measurement must be 32, 48 or 64 bytes; got %d", len(r.DestinationMeasurement)))
	case r.KeyID.IsZero():
		return missing("key_id")
	case r.Index < 1 || r.Index > 255:
		return invalid(fmt.Sprintf("index %d: a custodian's index is 1 to 255", r.Index))
	case strings.TrimSpace(r.Reason) == "" || len(r.Reason) > MaxReason || strings.ContainsAny(r.Reason, "\r\n"):
		// A receipt names a refusal by its reason, one line that says
		// something (receipt.Reason): one of spaces alone says nothing.
		return invalid(fmt.Sprintf("reason: one line, 1 to %d bytes, of more than spaces", MaxReason))
	case r.DecisionOpenMillis < 1 || r.DecisionOpenMillis > MaxDecisionOpenMillis:
		return invalid(fmt.Sprintf("decision_open_ms must be 1 to %d — for how many more milliseconds the decision the refusal is made under stays open; got %d", MaxDecisionOpenMillis, r.DecisionOpenMillis))
	case r.RefusedAt.IsZero():
		return missing("refused_at")
	case r.SigningKeyID.IsZero():
		return missing("signing_key_id")
	case len(r.Signature) == 0:
		return missing("signature")
	case r.AuditEventID.IsZero():
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "release_refusal: audit_event_id required (a refusal is on its custodian's record before it is sent)", nil)
	}
	// What names the refusal and what it is of comes off the wire: each is
	// held to what an ID is before anything of it is kept or logged
	// (finding A8-6).
	for _, id := range []struct{ name, v string }{
		{"refusal_id", string(r.RefusalID)}, {"decision_id", string(r.DecisionID)}, {"request_id", string(r.RequestID)},
		{"key_id", string(r.KeyID)}, {"signing_key_id", string(r.SigningKeyID)}, {"audit_event_id", string(r.AuditEventID)},
	} {
		if err := ids.CheckWire(id.v); err != nil {
			return invalid(fmt.Sprintf("%s: %v", id.name, err))
		}
	}
	return nil
}
