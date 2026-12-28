// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package cross_cloud_handshake_request

import (
	"fmt"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Validate runs static consistency checks on the request. Invariants
// enforced here:
//
//   - SchemaVersion is in the supported range.
//   - All required IDs (RequestID, DecisionID, SigningKeyID,
//     AuditEventID) are non-zero — un-evidenced handshakes are
//     structurally invalid (audit-first-class).
//   - DestinationTEEKind is one of the registered Provider constants
//     (factory.go AllProviders set).
//   - DestinationEndpoint is non-empty.
//   - HandshakeNonce is at least HandshakeNonceMinBytes.
//   - KEMSuites: from schema 2 at least one suite, none empty, none
//     twice; schema 1 names none (ADR 0029).
//   - CustodyLineage: a schema-3 request carries one, of at most
//     MaxCustodyLineageBytes, and a request of an earlier schema none
//     (SchemaVersionLineage, ADR 0042, decision 9). What it holds is the
//     destination's to judge, once the signature verifies.
//   - SourceMeasurement, when present, is 32, 48 or 64 bytes.
//     SourceEvidence may be empty (mutual attestation is optional).
//   - InitiatedAt is non-zero.
//   - Signature is non-empty (sign before send is required).
//
// The Validate function does NOT verify the signature itself — that
// is the job of VerifySignature, which requires a Resolver. Validate
// is the cheap structural check; VerifySignature is the cryptographic
// check.
func (r CrossCloudHandshakeRequest) Validate() error {
	if r.SchemaVersion < SchemaVersionMin || r.SchemaVersion > SchemaVersionMax {
		return shared_errors.Structural(
			shared_errors.CodeSchemaVersionUnsupported,
			"cross_cloud_handshake_request: schema_version out of supported range",
			nil,
		)
	}
	if r.RequestID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: request_id required",
			nil,
		)
	}
	if r.DecisionID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: decision_id required",
			nil,
		)
	}
	if r.DestinationTEEKind == "" {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: destination_tee_kind required",
			nil,
		)
	}
	// destination_tee_kind must be a known Provider — enforce against
	// the factory.go Provider set so a typo doesn't slip past structural
	// validation only to fail at Registry resolution time.
	if !isKnownProvider(r.DestinationTEEKind) {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("cross_cloud_handshake_request: unknown destination_tee_kind %q", r.DestinationTEEKind),
			nil,
		)
	}
	if r.DestinationEndpoint == "" {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: destination_endpoint required",
			nil,
		)
	}
	if len(r.HandshakeNonce) < HandshakeNonceMinBytes {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("cross_cloud_handshake_request: handshake_nonce must be at least %d bytes", HandshakeNonceMinBytes),
			nil,
		)
	}
	if r.SchemaVersion >= 2 {
		if len(r.KEMSuites) == 0 {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				"cross_cloud_handshake_request: kem_suites required from schema 2 (ADR 0029)",
				nil,
			)
		}
		seen := make(map[string]struct{}, len(r.KEMSuites))
		for i, s := range r.KEMSuites {
			if s == "" {
				return shared_errors.Structural(
					shared_errors.CodeFieldValueInvalid,
					fmt.Sprintf("cross_cloud_handshake_request: kem_suites[%d] is empty", i),
					nil,
				)
			}
			if _, dup := seen[s]; dup {
				return shared_errors.Structural(
					shared_errors.CodeFieldValueInvalid,
					fmt.Sprintf("cross_cloud_handshake_request: kem_suites names %q twice", s),
					nil,
				)
			}
			seen[s] = struct{}{}
		}
	} else if len(r.KEMSuites) != 0 {
		return shared_errors.Structural(
			shared_errors.CodeCrossFieldInconsistent,
			"cross_cloud_handshake_request: kem_suites is a schema-2 field; a schema-1 request names no suite",
			nil,
		)
	}
	switch lineage := r.SchemaVersion == SchemaVersionLineage; {
	case !lineage && len(r.CustodyLineage) != 0:
		return shared_errors.Structural(
			shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("cross_cloud_handshake_request: custody_lineage is a schema-%d field; a schema-%d request carries no lineage", SchemaVersionLineage, r.SchemaVersion),
			nil,
		)
	case lineage && len(r.CustodyLineage) == 0:
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("cross_cloud_handshake_request: custody_lineage required in a schema-%d request; a request that carries none is of schema %d", SchemaVersionLineage, SchemaVersionCurrent),
			nil,
		)
	case len(r.CustodyLineage) > MaxCustodyLineageBytes:
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("cross_cloud_handshake_request: custody_lineage of %d bytes; one is at most %d", len(r.CustodyLineage), MaxCustodyLineageBytes),
			nil,
		)
	}
	// SourceEvidence is optional (mutual attestation may be off). When
	// SourceMeasurement is provided it must be a whole measurement of a
	// supported length; partial measurements are rejected to prevent
	// type confusion at the destination.
	if len(r.SourceMeasurement) != 0 {
		if _, err := tee.MeasurementFromBytes(r.SourceMeasurement); err != nil {
			return shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("cross_cloud_handshake_request: source_measurement must be 32, 48 or 64 bytes when present; got %d", len(r.SourceMeasurement)),
				err,
			)
		}
	}
	if r.InitiatedAt.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: initiated_at required",
			nil,
		)
	}
	if r.SigningKeyID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: signing_key_id required",
			nil,
		)
	}
	if len(r.Signature) == 0 {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: signature required",
			nil,
		)
	}
	if r.AuditEventID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"cross_cloud_handshake_request: audit_event_id required (un-evidenced handshakes are invalid)",
			nil,
		)
	}
	// What names the handshake and what it is of comes off the wire: each
	// is held to what an ID is before anything of it is kept or logged — a
	// destination keeps a handshake by its request ID (finding A8-6).
	for _, id := range []struct{ name, v string }{
		{"request_id", string(r.RequestID)}, {"decision_id", string(r.DecisionID)},
		{"signing_key_id", string(r.SigningKeyID)}, {"audit_event_id", string(r.AuditEventID)},
	} {
		if err := ids.CheckWire(id.v); err != nil {
			return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("cross_cloud_handshake_request: %s: %v", id.name, err), nil)
		}
	}
	return nil
}

func isKnownProvider(p tee.Provider) bool {
	for _, known := range tee.AllProviders() {
		if p == known {
			return true
		}
	}
	return false
}
