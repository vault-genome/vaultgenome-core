// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package incident

import (
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// incidentDetectedPayload is the canonical-JSON body of an INCIDENT_DETECTED
// AuditEvent: what the incident is, and what the caller said of it. Nothing
// here cleans Detail: that it carries no plaintext is the caller's to see to
// (Trigger).
type incidentDetectedPayload struct {
	Scenario   string         `json:"scenario"`
	Severity   string         `json:"severity"`
	SessionID  ids.SessionID  `json:"session_id"`
	ManifestID ids.ManifestID `json:"manifest_id,omitempty"`
	Code       string         `json:"code"`
	Detail     string         `json:"detail,omitempty"`
}

func buildIncidentDetectedPayload(trig Trigger) ([]byte, error) {
	out, err := crypto.CanonicalJSON(&incidentDetectedPayload{
		Scenario:   ScenarioValidationHardFail,
		Severity:   SeverityError,
		SessionID:  trig.SessionID,
		ManifestID: trig.ManifestID,
		Code:       trig.Code,
		Detail:     trig.Detail,
	})
	if err != nil {
		return nil, shared_errors.Structural(
			CodePayloadEncodeFailed,
			"incident: audit payload encode failed (detected)",
			err,
		)
	}
	return out, nil
}

// incidentTerminatedPayload is the canonical-JSON body of an
// INCIDENT_TERMINATED AuditEvent: what was done. It names the
// INCIDENT_DETECTED event it belongs to, so whoever reads the log has each
// incident whole from this one.
type incidentTerminatedPayload struct {
	Scenario               string           `json:"scenario"`
	Severity               string           `json:"severity"`
	SessionID              ids.SessionID    `json:"session_id"`
	ManifestID             ids.ManifestID   `json:"manifest_id,omitempty"`
	DetectedEventID        ids.AuditEventID `json:"detected_event_id"`
	SessionInvalidated     bool             `json:"session_invalidated"`
	InvalidationFailedCode string           `json:"invalidation_failed_code,omitempty"`
	// Zeroized says whether the vault's keys were wiped. They are not
	// (SeverityError), and the event says so.
	Zeroized bool `json:"zeroized"`
}

func buildIncidentTerminatedPayload(result Result) ([]byte, error) {
	out, err := crypto.CanonicalJSON(&incidentTerminatedPayload{
		Scenario:               ScenarioValidationHardFail,
		Severity:               SeverityError,
		SessionID:              result.SessionID,
		ManifestID:             result.ManifestID,
		DetectedEventID:        result.DetectedEventID,
		SessionInvalidated:     result.SessionInvalidated,
		InvalidationFailedCode: result.InvalidationFailedCode,
		Zeroized:               false,
	})
	if err != nil {
		return nil, shared_errors.Structural(
			CodePayloadEncodeFailed,
			"incident: audit payload encode failed (terminated)",
			err,
		)
	}
	return out, nil
}
