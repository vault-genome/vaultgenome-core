// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package recovery_request defines the RecoveryRequest canonical contract: the
// request that opens the nine-stage flow (ADR 0015).
//
// It says who asks, for which genome, under which policy profile and from
// which contour. It carries no genome material. Trust Admission
// (internal/vault/trust) decides on it: a session is opened, or the request is
// denied.
//
// The contract is defined here alone, and SchemaVersion is its first field
// (R-13, docs/doctrine/README.md; invariant 9, ADR 0004).
package recovery_request

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// SchemaVersion constants for the RecoveryRequest contract.
//
// A reader MUST reject a message with SchemaVersion < Min or > Max
// (errors.CodeSchemaVersionUnsupported). Writers emit at Current.
const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1
)

// RecoveryRequest is the structured continuity-relevant request entering
// the vault.
type RecoveryRequest struct {
	// SchemaVersion is the wire-format version. Readers MUST validate this
	// first (R-13, docs/doctrine/README.md).
	SchemaVersion uint16 `json:"schema_version"`

	// RequestID is a globally unique identifier for this request.
	RequestID ids.RequestID `json:"request_id"`

	// GenomeID identifies the AI Genome being addressed. Never contains
	// genome material.
	GenomeID ids.GenomeID `json:"genome_id"`

	// PolicyProfile names the policy profile the request is to be evaluated
	// under. sagvd serves one, "gate". The policy itself is the vault's and
	// is not carried in the request.
	PolicyProfile string `json:"policy_profile"`

	// RequesterIdentity names who asks, as a stable string: a fingerprint, a
	// subject, or another name. The request does not prove it.
	RequesterIdentity string `json:"requester_identity"`

	// Contour is metadata about the operational contour originating the
	// request (jurisdiction, runtime environment class, operator role).
	// Must not carry genome material.
	Contour map[string]string `json:"contour,omitempty"`

	// CreatedAt is when the request was made, by the clock of whoever made
	// it. When the vault admitted it is the time of its REQUEST_RECEIVED
	// event.
	CreatedAt time.Time `json:"created_at"`
}
