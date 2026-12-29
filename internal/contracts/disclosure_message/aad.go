// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package disclosure_message

import (
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// RecipientAAD is the associated-data struct bound into every
// DisclosureMessage's AES-256-GCM seal. Its canonical-JSON bytes are the
// AAD argument to Seal in /internal/vault/disclosure. The worker opens
// the ciphertext with the same bytes, which the JobRequest carries beside
// it.
//
// It lives here and not in /internal/vault/disclosure because its shape
// is a fact of the wire and not a decision of the authority. Whoever
// holds a DisclosureMessage can rebuild it, and invariant 1 ("Vault is
// authority") lets no package outside the vault import the authority's.
//
// # Wire stability
//
// The fields and their JSON names do not change: with any others, no
// DisclosureMessage sealed before would open. The struct carries no
// SchemaVersion. Every field of it stands in the envelope as well, which
// the authority's signature covers: whoever holds the sealing key alone
// cannot change one without breaking that signature.
type RecipientAAD struct {
	SessionID      ids.SessionID     `json:"session_id"`
	ComponentID    ids.ComponentID   `json:"component_id"`
	SequenceIndex  uint32            `json:"sequence_index"`
	PolicyVersion  ids.PolicyVersion `json:"policy_version"`
	RecipientKeyID ids.KeyID         `json:"recipient_key_id"`
}

// BuildRecipientAAD returns the canonical-JSON bytes of a RecipientAAD
// populated from the five AAD-bound envelope fields. The result is
// passed as the AAD argument to keys.Sealer.Seal and to
// keys.Sealer.Open.
//
// The bytes a component was sealed under and the bytes it is opened with
// MUST be the same. This helper is the one place they come from: where
// they differ, every Open call returns "decryption failed" with no
// diagnostic hint as to why.
func BuildRecipientAAD(
	session ids.SessionID,
	component ids.ComponentID,
	seqIndex uint32,
	policy ids.PolicyVersion,
	recipient ids.KeyID,
) ([]byte, error) {
	aad := RecipientAAD{
		SessionID:      session,
		ComponentID:    component,
		SequenceIndex:  seqIndex,
		PolicyVersion:  policy,
		RecipientKeyID: recipient,
	}
	out, err := crypto.CanonicalJSON(&aad)
	if err != nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"disclosure_message: AAD encode failed",
			err,
		)
	}
	return out, nil
}

// BuildRecipientAADForMessage is the form for a DisclosureMessage that is
// at hand: it reconstructs the AAD bytes used to seal the envelope's
// payload. cmd/sagvd sends them to the worker beside the ciphertext.
//
// The caller is responsible for having verified the envelope's
// authority signature before invoking Open; a forged envelope that
// happens to produce a well-formed AAD would still fail GCM
// integrity, but relying on that alone conflates two layers of
// defence.
func BuildRecipientAADForMessage(d *DisclosureMessage) ([]byte, error) {
	if d == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"disclosure_message: nil receiver for AAD reconstruction",
			nil,
		)
	}
	return BuildRecipientAAD(
		d.SessionID,
		d.ComponentID,
		d.SequenceIndex,
		d.PolicyVersion,
		d.RecipientKeyID,
	)
}
