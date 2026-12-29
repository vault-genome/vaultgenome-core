// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package release_decision defines the ReleaseDecision canonical contract: the
// authority's signed decision that ends a flow.
//
// A validation that passes is not a release. The release is a decision of its
// own, which the vault makes on the ValidationResult (invariant 5, ADR 0004):
//
//	pass             → Release=true,  Reason="validation_pass"
//	conditional_fail → Release=false, Reason="conditional_fail_requires_review"
//	fail             → Release=false, Reason="validation_fail"
//
// A request that Trust Admission denied ends in one too (schema v2, ADR 0015).
// It has no session, or, where the operator's stop list came to deny the peer
// after it was admitted (ADR 0010), stands apart from it:
//
//	trust deny       → Release=false, Reason="trust_denied", AttestationID set
//
// A decision is signed, names its audit event, and does not change once it is
// issued.
package release_decision

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	// SchemaVersionMin stays at 1: a v1 decision (the three validation
	// reasons, every id set) is a valid v2 decision.
	SchemaVersionMin uint16 = 1
	// v2 (ADR 0015) adds ReasonTrustDenied and the AttestationID it cites.
	// session_id, manifest_id and validation_result_id are then empty,
	// because the flow never reached them.
	SchemaVersionMax     uint16 = 2
	SchemaVersionCurrent uint16 = 2
)

// Reason enumerates the admissible reason codes. The set is closed; any
// addition is a schema bump.
type Reason string

const (
	ReasonValidationPass                Reason = "validation_pass"
	ReasonValidationFail                Reason = "validation_fail"
	ReasonConditionalFailRequiresReview Reason = "conditional_fail_requires_review"
	// ReasonTrustDenied (schema v2): Trust Admission denied the request, at
	// its start, or by the operator's stop list before its end. The decision
	// rests on that denial alone: it cites no session and no validation.
	// Release is false.
	ReasonTrustDenied Reason = "trust_denied"
)

// ReleaseDecision is the terminal authority artifact.
type ReleaseDecision struct {
	SchemaVersion uint16         `json:"schema_version"`
	DecisionID    ids.DecisionID `json:"decision_id"`

	SessionID          ids.SessionID          `json:"session_id"`
	ManifestID         ids.ManifestID         `json:"manifest_id"`
	ValidationResultID ids.ValidationResultID `json:"validation_result_id"`

	// AttestationID (schema v2) cites the Trust Admission outcome a
	// trust_denied decision rests on. Required for that reason, optional
	// otherwise.
	AttestationID ids.AttestationID `json:"attestation_id,omitempty"`

	// Release is the boolean outcome.
	Release bool `json:"release"`

	// Reason is the machine-readable reason code, drawn from the closed set.
	Reason Reason `json:"reason"`

	// DecidedAt is when the vault decided, by its own clock.
	DecidedAt time.Time `json:"decided_at"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`

	// AuditEventID points at the RELEASE_DECIDED audit event that records
	// this decision. A decision without one is invalid.
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
}
