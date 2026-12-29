// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package incident

import (
	"encoding/hex"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

const (
	// ScenarioValidationHardFail is the scenario both events name:
	// validation gave an answer the OverallVerdict Fail.
	ScenarioValidationHardFail = "validation_hard_fail"

	// SeverityError is the severity both events name: the session is
	// invalidated and the keys stay, for the answer failed the policy and
	// the keys did not.
	SeverityError = "error"
)

// ---- stable code constants ------------------------------------------------

const (
	// Construction-time refusals (Structural).
	CodeMissingAuditChain         = "incident.missing_audit_chain"
	CodeMissingAuditSigner        = "incident.missing_audit_signer"
	CodeMissingAuditKeyID         = "incident.missing_audit_key_id"
	CodeMissingClock              = "incident.missing_clock"
	CodeMissingSessionInvalidator = "incident.missing_session_invalidator"

	// Per-call refusals (Structural).
	CodeMissingSessionID = "incident.missing_session_id"
	CodeMissingCode      = "incident.missing_code"

	// Audit-payload refusals (Structural).
	CodePayloadEncodeFailed = "incident.payload_encode_failed"
)

// DefaultAuditIDPrefix begins the AuditEvent IDs of a Service whose
// ServiceOptions name no prefix of their own.
const DefaultAuditIDPrefix = "audit-incident-"

// ---- pluggable seams ------------------------------------------------------

// SessionInvalidator is how the Service invalidates a session.
// internal/vault/orchestration gives its own, which also appends
// SESSION_INVALIDATED.
//
// The reason is a short, stable code, the name of the scenario, and goes into
// that event.
type SessionInvalidator interface {
	InvalidateSession(sessionID ids.SessionID, reason string) error
}

// SessionInvalidatorFunc adapts a function to SessionInvalidator.
type SessionInvalidatorFunc func(sessionID ids.SessionID, reason string) error

// InvalidateSession implements SessionInvalidator.
func (f SessionInvalidatorFunc) InvalidateSession(sessionID ids.SessionID, reason string) error {
	return f(sessionID, reason)
}

// ---- per-call trigger + result -------------------------------------------

// Trigger is what the caller says of the incident. All of it goes into the
// INCIDENT_DETECTED event.
type Trigger struct {
	// SessionID is the session the incident ends. Required.
	SessionID ids.SessionID

	// ManifestID is the ReconstructionJobManifest the answer was given to.
	ManifestID ids.ManifestID

	// Code names what failed: the code of the check, or the reason of the
	// release decision. Required.
	Code string

	// Detail is a short message for the operator. It must not carry the
	// model's plaintext or bytes of the answer (invariant #7).
	Detail string
}

// Result says what was done, and names both events.
type Result struct {
	SessionID  ids.SessionID
	ManifestID ids.ManifestID

	DetectedAt   time.Time
	TerminatedAt time.Time

	// DetectedEventID and TerminatedEventID are the AuditEvent.EventID of
	// INCIDENT_DETECTED and INCIDENT_TERMINATED.
	DetectedEventID   ids.AuditEventID
	TerminatedEventID ids.AuditEventID

	// SessionInvalidated reports whether the SessionInvalidator returned
	// nil. If it is false, the caller must treat the session as
	// compromised.
	SessionInvalidated bool

	// InvalidationFailedCode is the code of the SessionInvalidator's error,
	// empty when there was none.
	InvalidationFailedCode string
}

// ---- service --------------------------------------------------------------

// ServiceOptions collects the construction-time dependencies. NewService
// refuses options that lack a required field.
type ServiceOptions struct {
	// AuditChain takes both events. Required.
	AuditChain chain.Chain

	// AuditSigner signs them, under AuditKeyID: a key of
	// keys.PurposeSigningAudit. Both are required.
	AuditSigner keys.Signer
	AuditKeyID  ids.KeyID

	// Clock gives the time of each event. Required.
	Clock shared_time.Clock

	// SessionInvalidator invalidates the session. Required.
	SessionInvalidator SessionInvalidator

	// AuditIDPrefix begins the IDs of the events. Empty means
	// DefaultAuditIDPrefix.
	AuditIDPrefix string
}

// Service handles the incidents of one vault, one after the other. It keeps
// nothing of a call but the counter that makes its event IDs distinct.
type Service struct {
	mu sync.Mutex

	chain       chain.Chain
	auditSigner keys.Signer
	auditKID    ids.KeyID
	clock       shared_time.Clock

	invalidator SessionInvalidator

	auditPrefix string

	ctr uint64
}

// NewService constructs a Service. A missing dependency is a Structural
// refusal, so a program that is wired wrong stops when it starts.
func NewService(opts ServiceOptions) (*Service, error) {
	if opts.AuditChain == nil {
		return nil, shared_errors.Structural(
			CodeMissingAuditChain,
			"incident: audit_chain is required",
			nil,
		)
	}
	if opts.AuditSigner == nil {
		return nil, shared_errors.Structural(
			CodeMissingAuditSigner,
			"incident: audit_signer is required",
			nil,
		)
	}
	if opts.AuditKeyID.IsZero() {
		return nil, shared_errors.Structural(
			CodeMissingAuditKeyID,
			"incident: audit_key_id is required",
			nil,
		)
	}
	if opts.Clock == nil {
		return nil, shared_errors.Structural(
			CodeMissingClock,
			"incident: clock is required",
			nil,
		)
	}
	if opts.SessionInvalidator == nil {
		return nil, shared_errors.Structural(
			CodeMissingSessionInvalidator,
			"incident: session_invalidator is required",
			nil,
		)
	}
	prefix := opts.AuditIDPrefix
	if prefix == "" {
		prefix = DefaultAuditIDPrefix
	}
	return &Service{
		chain:       opts.AuditChain,
		auditSigner: opts.AuditSigner,
		auditKID:    opts.AuditKeyID,
		clock:       opts.Clock,
		invalidator: opts.SessionInvalidator,
		auditPrefix: prefix,
	}, nil
}

// ---- helpers --------------------------------------------------------------

// counterBytes renders a 64-bit counter in big-endian form for
// lexicographically sortable hex-encoded IDs.
func counterBytes(n uint64) []byte {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(n & 0xFF)
		n >>= 8
	}
	return b[:]
}

// mintAuditEventID returns the next minted audit event ID with the
// given suffix (detected / terminated). Must be called under s.mu.
func (s *Service) mintAuditEventID(suffix string) ids.AuditEventID {
	s.ctr++
	return ids.AuditEventID(s.auditPrefix + suffix + "-" + hex.EncodeToString(counterBytes(s.ctr)))
}
