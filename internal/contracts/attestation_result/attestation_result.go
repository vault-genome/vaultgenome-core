// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package attestation_result defines the AttestationResult canonical contract:
// the outcome of Trust Admission, stage 2 of the nine-stage flow.
//
// Trust is a gate, not a log: an outcome other than allow opens no session,
// and the flow ends in a signed refusal (invariant 2, ADR 0004). Two
// operational checks read this object when a candidate is validated:
// op.attestation_valid its signature and its outcome, op.attestation_ttl its
// IssuedAt and its TTL.
package attestation_result

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1

	// DefaultTTL is how long an attestation is good for where the authority
	// names no other time (internal/vault/trust), and how old Evidence may
	// be where sagvd's configuration names no other age.
	DefaultTTL = 5 * time.Minute
)

// Outcome enumerates the admissible verdicts of Trust Admission.
type Outcome string

const (
	OutcomeAllow    Outcome = "allow"
	OutcomeDeny     Outcome = "deny"
	OutcomeRestrict Outcome = "restrict"
)

// AttestationResult represents the outcome of Trust Admission for one
// RecoveryRequest.
type AttestationResult struct {
	SchemaVersion uint16            `json:"schema_version"`
	AttestationID ids.AttestationID `json:"attestation_id"`
	RequestID     ids.RequestID     `json:"request_id"`

	Outcome Outcome `json:"outcome"`
	Reason  string  `json:"reason,omitempty"`

	IssuedAt time.Time     `json:"issued_at"`
	TTL      time.Duration `json:"ttl"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`
}
