// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package validation_result defines the ValidationResult canonical contract:
// the verdict of the validation service on a candidate, in three dimensions.
//
// No candidate is released without one (invariant 5, ADR 0004). The
// operational dimension has a veto: when it fails, the verdict is fail,
// whatever the other two say (invariant 6). internal/validation/service
// computes the verdict (Aggregate) and puts it on the audit log.
package validation_result

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1
)

// Dimension names one of the three validation axes.
type Dimension string

const (
	DimensionSemantic    Dimension = "semantic"
	DimensionBehavioral  Dimension = "behavioral"
	DimensionOperational Dimension = "operational"
)

// Verdict is the result of a single dimension or of the overall aggregation.
type Verdict string

const (
	VerdictPass            Verdict = "pass"
	VerdictFail            Verdict = "fail"
	VerdictConditionalFail Verdict = "conditional_fail"
)

// Severity classifies a single Finding.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// Finding is one structured diagnostic produced during dimension evaluation.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// DimensionVerdict is the per-dimension verdict, score, threshold, findings.
type DimensionVerdict struct {
	Verdict   Verdict   `json:"verdict"`
	Score     float64   `json:"score"`     // [0.0, 1.0]
	Threshold float64   `json:"threshold"` // threshold evaluated against
	Details   []Finding `json:"details,omitempty"`
}

// EvidenceRef points at an AuditEvent that carries the authoritative record
// of something checked during validation.
type EvidenceRef struct {
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
	Kind         string           `json:"kind"`
}

// ValidationResult is the verdict object.
type ValidationResult struct {
	SchemaVersion uint16 `json:"schema_version"`

	ValidationResultID ids.ValidationResultID `json:"validation_result_id"`
	SessionID          ids.SessionID          `json:"session_id"`
	ManifestID         ids.ManifestID         `json:"manifest_id"`

	// Dimensions carries one entry per validation axis. The operational
	// entry is always present; semantic/behavioral may be absent if
	// operational failed, since they are then skipped.
	Dimensions map[Dimension]DimensionVerdict `json:"dimensions"`

	// OverallVerdict is the outcome of the three, by the rule of
	// service.Aggregate in internal/validation/service.
	OverallVerdict Verdict `json:"overall_verdict"`

	// Evidence lists pointers to audit events that back the verdict.
	Evidence []EvidenceRef `json:"evidence,omitempty"`

	// ValidatedAt is when the validation was completed, by the vault's
	// clock.
	ValidatedAt time.Time `json:"validated_at"`
}
