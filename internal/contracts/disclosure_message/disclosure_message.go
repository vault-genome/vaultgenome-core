// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package disclosure_message defines the DisclosureMessage canonical contract:
// the authority's permission to disclose one component of an AI Genome, with
// the component sealed in it.
//
// Disclosure is staged (invariant 4, ADR 0004): one message names one
// component, its place in the sequence, the session, the policy version, the
// moment and the key it was signed under.
//
// The component is sealed with AES-256-GCM to the recipient's key, under a
// nonce of twelve bytes (R-10, docs/doctrine/README.md). RecipientAAD binds
// the seal to this message. The message never carries a component in the
// clear.
package disclosure_message

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1

	// GCMNonceSize is the AES-256-GCM nonce size in bytes. Fixed at 12;
	// non-12-byte nonces are rejected at validation.
	GCMNonceSize = 12
)

// DisclosureMessage is one staged-disclosure authorization.
type DisclosureMessage struct {
	SchemaVersion uint16            `json:"schema_version"`
	DisclosureID  ids.DisclosureID  `json:"disclosure_id"`
	SessionID     ids.SessionID     `json:"session_id"`
	ComponentID   ids.ComponentID   `json:"component_id"`
	PolicyVersion ids.PolicyVersion `json:"policy_version"`

	// SequenceIndex is the 0-based order of this disclosure within the
	// session. It rises by one with no gaps, which internal/vault/disclosure
	// enforces and not this package.
	SequenceIndex uint32 `json:"sequence_index"`

	// SealedPayload is the AES-256-GCM ciphertext of the component material.
	// Empty payloads are rejected as invalid authorizations.
	SealedPayload []byte `json:"sealed_payload"`

	// Nonce is the GCM nonce used to seal SealedPayload. Must be exactly
	// GCMNonceSize bytes.
	Nonce []byte `json:"nonce"`

	// RecipientKeyID names the worker's key the payload was sealed to.
	RecipientKeyID ids.KeyID `json:"recipient_key_id"`

	AuthorizedAt time.Time `json:"authorized_at"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`
}
