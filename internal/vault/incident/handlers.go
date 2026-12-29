// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package incident

import (
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// HandleValidationHardFail ends the session of an answer that got
// OverallVerdict=fail: the session is invalidated and the keys stay.
//
// INCIDENT_DETECTED is appended before the session is touched, and
// INCIDENT_TERMINATED after it, before the call returns. An error of the
// SessionInvalidator is recorded in INCIDENT_TERMINATED and is not returned.
//
// Trigger.Code names the check that failed, as the operator's page lists them
// (docs/operator/03_incident_response.md §2).
func (s *Service) HandleValidationHardFail(trig Trigger) (*Result, error) {
	if trig.SessionID.IsZero() {
		return nil, shared_errors.Structural(
			CodeMissingSessionID,
			"incident: trigger.session_id is required",
			nil,
		)
	}
	if trig.Code == "" {
		return nil, shared_errors.Structural(
			CodeMissingCode,
			"incident: trigger.code is required",
			nil,
		)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	detectedAt := s.clock.Now().UTC()

	// ---- before anything is done: INCIDENT_DETECTED ----
	detectedPayload, err := buildIncidentDetectedPayload(trig)
	if err != nil {
		return nil, err
	}
	detectedSkel := audit_event.AuditEvent{
		SchemaVersion: audit_event.SchemaVersionCurrent,
		EventID:       s.mintAuditEventID("detected"),
		Kind:          audit_event.KindIncidentDetected,
		OccurredAt:    detectedAt,
		SessionID:     trig.SessionID,
		ManifestID:    trig.ManifestID,
		Payload:       detectedPayload,
		SigningKeyID:  s.auditKID,
	}
	detectedSealed, err := s.chain.Append(detectedSkel, s.auditSigner)
	if err != nil {
		// Nothing has been done: the caller retries or escalates.
		return nil, err
	}

	// ---- the session is invalidated ----
	result := Result{
		SessionID:       trig.SessionID,
		ManifestID:      trig.ManifestID,
		DetectedAt:      detectedAt,
		DetectedEventID: detectedSealed.EventID,
	}

	invErr := s.invalidator.InvalidateSession(trig.SessionID, ScenarioValidationHardFail)
	if invErr == nil {
		result.SessionInvalidated = true
	} else {
		result.SessionInvalidated = false
		if code := shared_errors.CodeOf(invErr); code != "" {
			result.InvalidationFailedCode = code
		} else {
			// An error without a code still leaves one on the record.
			result.InvalidationFailedCode = "incident.invalidator_failed"
		}
	}

	// ---- before the call returns: INCIDENT_TERMINATED ----
	terminatedAt := s.clock.Now().UTC()
	if terminatedAt.Before(detectedAt) {
		terminatedAt = detectedAt
	}
	result.TerminatedAt = terminatedAt

	terminatedPayload, err := buildIncidentTerminatedPayload(result)
	if err != nil {
		return nil, err
	}
	terminatedSkel := audit_event.AuditEvent{
		SchemaVersion: audit_event.SchemaVersionCurrent,
		EventID:       s.mintAuditEventID("terminated"),
		Kind:          audit_event.KindIncidentTerminated,
		OccurredAt:    terminatedAt,
		SessionID:     trig.SessionID,
		ManifestID:    trig.ManifestID,
		Payload:       terminatedPayload,
		SigningKeyID:  s.auditKID,
	}
	terminatedSealed, err := s.chain.Append(terminatedSkel, s.auditSigner)
	if err != nil {
		// The session is invalidated, and INCIDENT_DETECTED stands on the
		// log alone (docs/operator/03_incident_response.md §3).
		return nil, err
	}
	result.TerminatedEventID = terminatedSealed.EventID
	return &result, nil
}
