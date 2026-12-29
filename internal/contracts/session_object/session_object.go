// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package session_object defines the SessionObject canonical contract: the
// signed, time-bounded session in which components of a genome may be
// disclosed (invariant 3, ADR 0004).
//
// The vault issues it once Trust Admission allows the request
// (internal/vault/session). It ends at ExpiresAt. An incident, and a flow
// that is aborted, invalidate it. Its SessionID stands on every object that
// comes after it in the flow.
package session_object

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1
)

// State enumerates the session lifecycle states. These are the states a
// session can legitimately be in when serialized. internal/vault/session
// moves a session between them: it sets active and invalidated alone, and
// refuses an active session that is past ExpiresAt.
type State string

const (
	StateActive      State = "active"
	StateSuspended   State = "suspended"   // policy-gated pause
	StateInvalidated State = "invalidated" // incident-triggered termination
	StateExpired     State = "expired"     // TTL elapsed
)

// SessionObject represents an active trusted session.
type SessionObject struct {
	SchemaVersion uint16            `json:"schema_version"`
	SessionID     ids.SessionID     `json:"session_id"`
	RequestID     ids.RequestID     `json:"request_id"`
	GenomeID      ids.GenomeID      `json:"genome_id"`
	PolicyVersion ids.PolicyVersion `json:"policy_version"`

	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`

	State State `json:"state"`

	// SigningKeyID identifies the vault key that signed this object.
	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg crypto.SignatureSuite `json:"alg,omitempty"`

	// Signature is the signature over CanonicalBytes, which leave Signature
	// itself out (R-13, docs/doctrine/README.md).
	Signature []byte `json:"signature"`
}
